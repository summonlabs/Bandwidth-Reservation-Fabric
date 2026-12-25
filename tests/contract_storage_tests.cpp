// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Durable state contracts: whatever was acknowledged is there after a restart,
// a damaged or unreadable store is refused instead of guessed at, and an
// inspection tells the truth about both.
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include "brf/brf.hpp"
#include "support/fixtures.hpp"
#include "support/process.hpp"
#include "support/test_harness.hpp"

#ifndef _WIN32
#include <sys/resource.h>
#include <sys/stat.h>

#include <csignal>
#endif

using namespace brf;  // NOLINT(google-build-using-namespace)
using namespace brf::test;

namespace {

constexpr std::int64_t kGbit = 1000000000LL;
constexpr std::size_t kSmallRecordBytes = 30;  // 22 bytes of header, 8 of payload

[[nodiscard]] std::string record_payload(std::uint64_t value) {
  Writer writer(32);
  writer.u64(value);
  return writer.take();
}

[[nodiscard]] std::string read_file(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream bytes;
  bytes << stream.rdbuf();
  return bytes.str();
}

void write_file(const std::string& path, const std::string& bytes) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

[[nodiscard]] Store::Options options_for(const TempDir& directory) {
  Store::Options options;
  options.directory = directory.str();
  return options;
}

/// Appends the given number of small records to a new store and closes it.
[[nodiscard]] bool fill_store(const TempDir& directory, std::uint64_t records) {
  Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
  if (!store) return false;
  for (std::uint64_t i = 0; i < records; ++i) {
    if (!store.value()->append(RecordKind::kFabricBoot, record_payload(i))) return false;
  }
  return store.value()->close().has_value();
}

[[nodiscard]] Result<std::unique_ptr<ReservationCoordinator>> restart(Fixture& fixture) {
  fixture.coordinator.reset();
  CoordinatorConfig config;
  config.store_directory = fixture.directory_.str();
  config.clock = fixture.clock_;
  return ReservationCoordinator::open(config);
}

[[nodiscard]] codec::RequestContext request(FabricEpoch epoch, std::uint64_t attempt) {
  return context_of(epoch, claimant_a(), ClaimantGeneration(1), Identity128::derive(claimant_b(), attempt));
}

[[nodiscard]] codec::RequestContext authority(FabricEpoch epoch) {
  return context_of(epoch, claimant_b(), ClaimantGeneration(1), {}, "brf-authority");
}

struct Inspection {
  int exit_code = -1;
  std::string output;
};

[[nodiscard]] Inspection inspect(const std::vector<std::string>& arguments) {
  Inspection inspection;
  Result<ChildProcess> child = ChildProcess::spawn(BRF_INSPECT_EXECUTABLE, arguments);
  if (!child) return inspection;
  for (;;) {
    Result<std::string> line = child.value().read_line();
    if (!line) break;
    inspection.output += line.value() + "\n";
  }
  inspection.exit_code = child.value().wait();
  return inspection;
}

[[nodiscard]] bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

/// Keeps other programs from reading a file for the lifetime of the object.
class Unreadable {
 public:
  explicit Unreadable(const std::string& path) : path_(path) {
#ifdef _WIN32
    handle_ = ::CreateFileA(path_.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    active_ = handle_ != INVALID_HANDLE_VALUE;
#else
    // The superuser reads every file, whatever its mode says.
    active_ = ::geteuid() != 0 && ::chmod(path_.c_str(), 0) == 0;
#endif
  }
  ~Unreadable() {
#ifdef _WIN32
    if (active_) ::CloseHandle(handle_);
#else
    if (active_) (void)::chmod(path_.c_str(), S_IRUSR | S_IWUSR);
#endif
  }
  Unreadable(const Unreadable&) = delete;
  Unreadable& operator=(const Unreadable&) = delete;

  [[nodiscard]] bool active() const { return active_; }

 private:
  std::string path_;
  bool active_ = false;
#ifdef _WIN32
  HANDLE handle_ = nullptr;
#endif
};

/// Makes writes behind the given offset of a file fail, as a full disk does.
class WriteBarrier {
 public:
  WriteBarrier(const std::string& path, std::uint64_t offset) {
#ifdef _WIN32
    offset_ = static_cast<DWORD>(offset);
    handle_ = ::CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, 0, nullptr);
    opened_ = handle_ != INVALID_HANDLE_VALUE;
    active_ = opened_ && ::LockFile(handle_, offset_, 0, kLength, 0) != 0;
#else
    (void)path;
    previous_ = std::signal(SIGXFSZ, SIG_IGN);
    if (::getrlimit(RLIMIT_FSIZE, &saved_) == 0) {
      struct rlimit limited = saved_;
      limited.rlim_cur = static_cast<rlim_t>(offset);
      active_ = ::setrlimit(RLIMIT_FSIZE, &limited) == 0;
    }
#endif
  }
  ~WriteBarrier() {
#ifdef _WIN32
    if (active_) ::UnlockFile(handle_, offset_, 0, kLength, 0);
    if (opened_) ::CloseHandle(handle_);
#else
    if (active_) (void)::setrlimit(RLIMIT_FSIZE, &saved_);
    (void)std::signal(SIGXFSZ, previous_);
#endif
  }
  WriteBarrier(const WriteBarrier&) = delete;
  WriteBarrier& operator=(const WriteBarrier&) = delete;

  [[nodiscard]] bool active() const { return active_; }

 private:
  bool active_ = false;
#ifdef _WIN32
  static constexpr DWORD kLength = 1000000;
  HANDLE handle_ = nullptr;
  DWORD offset_ = 0;
  bool opened_ = false;
#else
  struct rlimit saved_ {};
  void (*previous_)(int) = SIG_DFL;
#endif
};

}  // namespace

// --- acknowledged state is loaded again ---------------------------------------

BRF_TEST(contract_storage, a_snapshot_with_many_attempts_is_recovered) {
  // The coordinator keeps 262144 attempts by default; a snapshot with 70000 of
  // them must start again. It is written here as version 1.0.0 wrote it.
  TempDir directory;
  constexpr std::uint64_t kAttempts = 70000;
  {
    Writer writer;
    codec::encode(writer, FabricEpoch(4));
    writer.fixed128(claimant_b());
    codec::encode(writer, DurableSequence(1));
    for (int empty = 0; empty < 6; ++empty) writer.count(0);  // capacity ... edges
    writer.count(kAttempts);
    for (std::uint64_t i = 0; i < kAttempts; ++i) {
      codec::AttemptMutation attempt;
      attempt.attempt = Identity128::derive(claimant_a(), i);
      attempt.claimant = claimant_a();
      attempt.outcome = AdmissionOutcome::kInsufficientCapacity;
      codec::encode(writer, attempt);
    }
    for (int empty = 0; empty < 4; ++empty) writer.count(0);  // fences ... retired
    Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
    BRF_REQUIRE(store.has_value());
    codec::DurableRecord boot;
    boot.epoch.epoch = FabricEpoch(4);
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, codec::encode_record(boot)).has_value());
    BRF_REQUIRE(store.value()->write_snapshot(writer.buffer()).has_value());
    BRF_REQUIRE(store.value()->rotate_journal().has_value());
  }
  BRF_CHECK_EQ(inspect({"--store", directory.str()}).exit_code, 0);
  CoordinatorConfig config;
  config.store_directory = directory.str();
  Result<std::unique_ptr<ReservationCoordinator>> opened = ReservationCoordinator::open(config);
  BRF_REQUIRE_OK(opened);
  const FabricEpoch epoch = opened.value()->incarnation().epoch;
  BRF_CHECK_EQ(epoch.value(), std::uint64_t{5});
  Result<AttemptReconciliation> known = opened.value()->reconcile_attempt(
      request(epoch, 1), Identity128::derive(claimant_a(), kAttempts - 1));
  BRF_REQUIRE_OK(known);
  BRF_CHECK(known.value().known);
}

BRF_TEST(contract_storage, a_long_maintenance_reason_survives_a_restart) {
  Fixture fixture;
  ResourceCapacity capacity = capacity_of("r1", 100 * kGbit, 1);
  MaintenanceWindow window;
  window.interval = window_of(kBaseEpochNs + 5 * kHour, kBaseEpochNs + 6 * kHour);
  window.reason = std::string(300, 'm');
  capacity.maintenance.push_back(window);
  BRF_REQUIRE_OK(fixture.coordinator->ingest_capacity(snapshot_of({capacity}, 1, fixture.epoch()), {},
                                                      authority(fixture.epoch())));
  Result<std::unique_ptr<ReservationCoordinator>> opened = restart(fixture);
  BRF_REQUIRE_OK(opened);
  Result<std::vector<RemainingCapacity>> remaining =
      opened.value()->query_remaining(name_of("r1"), window.interval);
  BRF_REQUIRE_OK(remaining);
  BRF_REQUIRE(remaining.value().size() == 1);
  BRF_CHECK(remaining.value().front().maintenance_covers);
}

BRF_TEST(contract_storage, an_unused_recurrence_count_survives_a_restart) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  ReservationTerms terms = terms_of(claimant_a(), ClaimantGeneration(1), "r1", 10 * kGbit,
                                    window_of(kBaseEpochNs + kHour, kBaseEpochNs + 2 * kHour));
  terms.recurrence.enabled = false;
  terms.recurrence.count = 5000;
  Result<CommitResult> created =
      fixture.coordinator->create_reservation(request(fixture.epoch(), 1), terms, {}, false, {});
  BRF_REQUIRE_OK(created);
  const ReservationId id = created.value().record.id;
  BRF_REQUIRE(!id.is_nil());
  Result<std::unique_ptr<ReservationCoordinator>> opened = restart(fixture);
  BRF_REQUIRE_OK(opened);
  BRF_CHECK_OK(opened.value()->get_reservation(id, ReservationGeneration(1)));
}

BRF_TEST(contract_storage, a_pending_recall_keeps_its_grace_over_a_restart) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> created = fixture.coordinator->create_reservation(
      request(fixture.epoch(), 1),
      terms_of(claimant_a(), ClaimantGeneration(1), "r1", 40 * kGbit,
               window_of(kBaseEpochNs + kHour, kBaseEpochNs + 4 * kHour), "fabric-default",
               GuaranteeClass::kScavenger),
      {}, false, {});
  BRF_REQUIRE_OK(created);
  const ReservationId id = created.value().record.id;
  Result<LifecycleResult> recalled = fixture.coordinator->recall_reservation(
      request(fixture.epoch(), 2), id, ReservationGeneration(1), Timestamp{kBaseEpochNs + 2 * kHour},
      Duration{10 * kMinute}, false);
  BRF_REQUIRE_OK(recalled);
  Result<std::unique_ptr<ReservationCoordinator>> opened = restart(fixture);
  BRF_REQUIRE_OK(opened);
  Result<ReservationRecord> record = opened.value()->get_reservation(id, ReservationGeneration(1));
  BRF_REQUIRE_OK(record);
  BRF_CHECK(record.value().state == ReservationState::kRecallPending);
  BRF_CHECK_EQ(record.value().recall_grace.ns, 10 * kMinute);
  // Within the grace the capacity is still taken.
  Result<std::vector<RemainingCapacity>> remaining = opened.value()->query_remaining(
      name_of("r1"), window_of(kBaseEpochNs + 2 * kHour + kMinute, kBaseEpochNs + 3 * kHour));
  BRF_REQUIRE_OK(remaining);
  BRF_REQUIRE(remaining.value().size() == 1);
  BRF_CHECK_EQ(remaining.value().front().remaining.bps, 60 * kGbit);
}

BRF_TEST(contract_storage, a_failed_append_does_not_harm_later_records) {
  TempDir directory;
  {
    Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
    BRF_REQUIRE(store.has_value());
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(1)).has_value());
    {
      // The device takes the first part of the record and refuses the rest.
      const WriteBarrier barrier(store.value()->journal_path(), kSmallRecordBytes + 5000);
      BRF_REQUIRE(barrier.active());
      BRF_CHECK(!store.value()->append(RecordKind::kFabricBoot, std::string(20000, 'x')).has_value());
    }
    for (std::uint64_t i = 2; i < 5; ++i) {
      Result<DurableSequence> sequence = store.value()->append(RecordKind::kFabricBoot, record_payload(i));
      BRF_REQUIRE_OK(sequence);
      BRF_CHECK_EQ(sequence.value().value(), i);
    }
    BRF_CHECK_OK(store.value()->close());
  }
  Result<std::unique_ptr<Store>> reopened = Store::open(options_for(directory), nullptr);
  BRF_REQUIRE_OK(reopened);
  BRF_REQUIRE(reopened.value()->records().size() == 4);
  BRF_CHECK_EQ(reopened.value()->records().back().payload, record_payload(4));
}

BRF_TEST(contract_storage, rotation_empties_a_journal_that_is_being_read) {
  TempDir directory;
  Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
  BRF_REQUIRE(store.has_value());
  BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(1)).has_value());
  BRF_REQUIRE(store.value()->write_snapshot("STATE").has_value());
  {
    std::ifstream reader(store.value()->journal_path(), std::ios::binary);
    BRF_REQUIRE(reader.is_open());
    BRF_CHECK_OK(store.value()->rotate_journal());
  }
  BRF_CHECK_EQ(read_file(store.value()->journal_path()).size(), std::size_t{0});
  BRF_CHECK_OK(store.value()->append(RecordKind::kFabricBoot, record_payload(2)));
  BRF_CHECK_EQ(read_file(store.value()->journal_path()).size(), kSmallRecordBytes);
}

// --- a store that cannot be trusted is refused --------------------------------

BRF_TEST(contract_storage, a_snapshot_that_cannot_be_read_is_not_a_missing_one) {
  TempDir directory;
  std::string snapshot_path;
  {
    Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
    BRF_REQUIRE(store.has_value());
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(1)).has_value());
    BRF_REQUIRE(store.value()->write_snapshot("STATE").has_value());
    BRF_REQUIRE(store.value()->rotate_journal().has_value());
    snapshot_path = store.value()->snapshot_path();
  }
  {
    const Unreadable held(snapshot_path);
    if (!held.active()) {
      report_note("this account reads every file; the case needs one that does not");
      return;
    }
    Result<std::unique_ptr<Store>> refused = Store::open(options_for(directory), nullptr);
    BRF_CHECK(!refused.has_value());
    BRF_CHECK_EQ(refused.error().code, ErrorCode::kIo);
  }
  Result<std::unique_ptr<Store>> opened = Store::open(options_for(directory), nullptr);
  BRF_REQUIRE_OK(opened);
  BRF_CHECK_EQ(std::string(opened.value()->snapshot_payload()), std::string("STATE"));
}

BRF_TEST(contract_storage, a_damaged_length_is_corruption_not_a_torn_tail) {
  // In the middle of the journal it would take the later records with it, in the
  // last record the acknowledged record itself.
  for (const std::size_t damaged : {std::size_t{1}, std::size_t{3}}) {
    TempDir directory;
    BRF_REQUIRE(fill_store(directory, 4));
    const std::string journal_path = directory.str() + "/fabric.brfjournal";
    std::string bytes = read_file(journal_path);
    BRF_REQUIRE(bytes.size() == 4 * kSmallRecordBytes);
    bytes[damaged * kSmallRecordBytes + 5] = 0x10;  // 30 bytes become 4126
    write_file(journal_path, bytes);
    Result<std::unique_ptr<Store>> refused = Store::open(options_for(directory), nullptr);
    BRF_CHECK(!refused.has_value());
    BRF_CHECK_EQ(refused.error().code, ErrorCode::kCorrupt);
    BRF_CHECK_EQ(read_file(journal_path), bytes);
  }
}

BRF_TEST(contract_storage, a_journal_without_its_snapshot_is_refused) {
  TempDir directory;
  std::string snapshot_path;
  {
    Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
    BRF_REQUIRE(store.has_value());
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(1)).has_value());
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(2)).has_value());
    BRF_REQUIRE(store.value()->write_snapshot("STATE").has_value());
    BRF_REQUIRE(store.value()->rotate_journal().has_value());
    BRF_REQUIRE(store.value()->append(RecordKind::kFabricBoot, record_payload(3)).has_value());
    snapshot_path = store.value()->snapshot_path();
  }
  BRF_REQUIRE(std::filesystem::remove(snapshot_path));
  Result<std::unique_ptr<Store>> refused = Store::open(options_for(directory), nullptr);
  BRF_CHECK(!refused.has_value());
  BRF_CHECK_EQ(refused.error().code, ErrorCode::kCorrupt);
}

BRF_TEST(contract_storage, a_lost_store_identity_is_not_regenerated) {
  TempDir directory;
  BRF_REQUIRE(fill_store(directory, 2));
  const std::string identity_path = directory.str() + "/fabric.brfstore";
  BRF_REQUIRE(std::filesystem::remove(identity_path));
  Result<std::unique_ptr<Store>> refused = Store::open(options_for(directory), nullptr);
  BRF_CHECK(!refused.has_value());
  BRF_CHECK_EQ(refused.error().code, ErrorCode::kCorrupt);
  BRF_CHECK(!std::filesystem::exists(identity_path));
}

// --- decoding -----------------------------------------------------------------

BRF_TEST(contract_storage, a_count_is_checked_before_memory_is_reserved) {
  Writer writer;
  writer.count(kMaxCollectionItems);
  writer.u64(0);
  Reader reader(writer.buffer());
  std::vector<ReservationRecord> records;
  BRF_CHECK(!codec::decode_list(reader, records).has_value());
  BRF_CHECK(records.capacity() < kMaxCollectionItems);
  Reader framed(writer.buffer());
  BRF_CHECK(!framed.peek_count(kMaxCollectionItems).has_value());
}

// --- inspection ---------------------------------------------------------------

BRF_TEST(contract_storage, inspection_refuses_malformed_options) {
  TempDir directory;
  BRF_REQUIRE(fill_store(directory, 0));
  const std::string store = directory.str();
  BRF_CHECK_EQ(inspect({"--store", store, "--max", "12x"}).exit_code, 1);
  BRF_CHECK_EQ(inspect({"--store", store, "--max", "-1"}).exit_code, 1);
  BRF_CHECK_EQ(inspect({"--store", store, "--max"}).exit_code, 1);
  BRF_CHECK_EQ(inspect({"--store", store, "--reservation"}).exit_code, 1);
  BRF_CHECK_EQ(inspect({"--store", store, "--store", store}).exit_code, 1);
  BRF_CHECK_EQ(inspect({"--store", store, "--max", "12"}).exit_code, 0);
}

BRF_TEST(contract_storage, inspection_reports_a_store_no_coordinator_would_open) {
  {
    TempDir directory;
    {
      Result<std::unique_ptr<Store>> store = Store::open(options_for(directory), nullptr);
      BRF_REQUIRE(store.has_value());
      BRF_REQUIRE(store.value()->write_snapshot("not a state").has_value());
    }
    const Inspection inspection = inspect({"--store", directory.str()});
    BRF_CHECK_EQ(inspection.exit_code, 2);
    BRF_CHECK(contains(inspection.output, "SNAPSHOT INVALID"));
  }
  Fixture fixture;
  BRF_REQUIRE_OK(fixture.coordinator->compact());
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  fixture.coordinator.reset();
  BRF_CHECK_EQ(inspect({"--store", fixture.directory_.str()}).exit_code, 0);
  BRF_REQUIRE(std::filesystem::remove(fixture.directory_.str() + "/fabric.brfsnap"));
  const Inspection inspection = inspect({"--store", fixture.directory_.str()});
  BRF_CHECK_EQ(inspection.exit_code, 2);
  BRF_CHECK(contains(inspection.output, "records are missing"));
}

BRF_TEST(contract_storage, inspection_shows_the_state_after_compaction) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  std::vector<std::string> ids;
  for (std::uint64_t i = 1; i <= 3; ++i) {
    Result<CommitResult> created = fixture.coordinator->create_reservation(
        request(fixture.epoch(), i),
        terms_of(claimant_a(), ClaimantGeneration(1), "r1", 10 * kGbit,
                 window_of(kBaseEpochNs + kHour, kBaseEpochNs + 2 * kHour)),
        {}, false, {});
    BRF_REQUIRE_OK(created);
    ids.push_back(created.value().record.id.to_hex());
    if (i == 2) BRF_REQUIRE_OK(fixture.coordinator->compact());
  }
  // One reservation of the snapshot is released behind it.
  BRF_REQUIRE_OK(fixture.coordinator->release_reservation(
      request(fixture.epoch(), 9), Identity128::from_hex(ids[0]).value(), ReservationGeneration(1)));
  // The coordinator keeps the store open and goes on after the inspection.
  const std::string journal_path = fixture.directory_.str() + "/fabric.brfjournal";
  const std::string before = read_file(journal_path);
  const Inspection inspection = inspect({"--store", fixture.directory_.str(), "--reservations"});
  BRF_CHECK_EQ(inspection.exit_code, 0);
  BRF_CHECK(contains(inspection.output, "id=" + ids[0] + " generation=1 state=RELEASED"));
  BRF_CHECK(contains(inspection.output, "id=" + ids[1] + " generation=1 state=COMMITTED"));
  BRF_CHECK(contains(inspection.output, "id=" + ids[2] + " generation=1 state=COMMITTED"));
  BRF_CHECK_EQ(read_file(journal_path), before);
  BRF_CHECK_OK(fixture.coordinator->compact());
}
