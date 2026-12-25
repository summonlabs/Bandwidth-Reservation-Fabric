// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// brf-inspect: reads durable state without a coordinator. Read-only: the store
// is opened through the reader helpers, never through append paths, so an
// inspection cannot mutate the fabric it is inspecting.
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "brf/brf.hpp"

namespace {

struct Counts {
  std::map<std::string, std::uint64_t> by_kind;
  std::uint64_t records = 0;
  std::uint64_t bytes = 0;
};

struct Arguments {
  std::string directory;
  std::size_t limit = 32;
  bool records = false;
  bool reservations = false;
  bool help = false;
};

void usage() {
  std::printf(
      "brf-inspect --store <dir> [--records] [--reservations] [--max <n>]\n"
      "  Verifies durable integrity (snapshot seal, record checksums, sequence\n"
      "  monotonicity) and prints a bounded summary of the durable state.\n");
}

[[nodiscard]] brf::Status parse_arguments(int argc, char** argv, Arguments& out) {
  bool limit_given = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view name = argv[i];
    if (name == "--help") {
      out.help = true;
    } else if (name == "--records") {
      out.records = true;
    } else if (name == "--reservations") {
      out.reservations = true;
    } else if (name == "--store" || name == "--max") {
      if (i + 1 >= argc) {
        return brf::make_error(brf::ErrorCode::kInvalidArgument, std::string(name) + " needs a value");
      }
      const std::string_view value = argv[++i];
      if (name == "--store") {
        if (!out.directory.empty() || value.empty()) {
          return brf::make_error(brf::ErrorCode::kInvalidArgument, "--store takes one directory");
        }
        out.directory = std::string(value);
      } else {
        const brf::Result<std::uint64_t> limit = brf::parse_uint64_decimal(value);
        if (!limit || limit_given) {
          return brf::make_error(brf::ErrorCode::kInvalidArgument, "--max takes one whole number");
        }
        out.limit = static_cast<std::size_t>(limit.value());
        limit_given = true;
      }
    } else {
      return brf::make_error(brf::ErrorCode::kInvalidArgument, "unknown option " + std::string(name));
    }
  }
  if (out.directory.empty() && !out.help) {
    return brf::make_error(brf::ErrorCode::kInvalidArgument, "--store is required");
  }
  return {};
}

/// The reservations as the snapshot and the records behind it leave them.
class Reservations {
 public:
  void put(const brf::ReservationRecord& record) {
    const auto [slot, fresh] = index_.try_emplace(Key{record.id, record.generation.value()}, items_.size());
    if (fresh) {
      items_.push_back(record);
    } else {
      items_[slot->second] = record;
    }
  }

  void apply(const brf::codec::DurableRecord& record) {
    switch (record.kind) {
      case brf::RecordKind::kReservationCommit:
      case brf::RecordKind::kReservationAmend:
      case brf::RecordKind::kReservationSeries:
        if (record.reservation.supersede_record) {
          set_state(record.reservation.record.predecessor, record.reservation.record.predecessor_generation,
                    brf::ReservationState::kSuperseded);
        }
        put(record.reservation.record);
        for (const brf::ReservationRecord& member : record.reservation.members) {
          put(member);
        }
        for (const brf::codec::StateMutation& companion : record.reservation.companions) {
          set_state(companion.id, companion.generation, companion.to_state);
        }
        break;
      case brf::RecordKind::kReservationState:
        set_state(record.state.id, record.state.generation, record.state.to_state);
        break;
      case brf::RecordKind::kReservationApplicability: {
        brf::ReservationRecord* target = find(record.applicability.id, record.applicability.generation);
        if (target != nullptr) target->applicability = record.applicability.applicability;
        break;
      }
      case brf::RecordKind::kRetire:
        for (std::size_t i = 0; i < record.retire.ids.size(); ++i) {
          set_state(record.retire.ids[i], record.retire.generations[i], brf::ReservationState::kRetired);
        }
        break;
      default:
        break;
    }
  }

  [[nodiscard]] const std::vector<brf::ReservationRecord>& items() const { return items_; }

 private:
  using Key = std::pair<brf::ReservationId, std::uint64_t>;

  [[nodiscard]] brf::ReservationRecord* find(const brf::ReservationId& id,
                                             brf::ReservationGeneration generation) {
    const auto slot = index_.find(Key{id, generation.value()});
    return slot == index_.end() ? nullptr : &items_[slot->second];
  }

  void set_state(const brf::ReservationId& id, brf::ReservationGeneration generation,
                 brf::ReservationState state) {
    brf::ReservationRecord* target = find(id, generation);
    if (target != nullptr) target->state = state;
  }

  std::vector<brf::ReservationRecord> items_;
  std::map<Key, std::size_t> index_;
};

[[nodiscard]] brf::Status decode_snapshot(const std::string& payload, brf::codec::SnapshotState& state) {
  brf::Reader reader(payload);
  brf::Status decoded = brf::codec::decode(reader, state);
  if (decoded && !reader.exhausted()) {
    return brf::make_error(brf::ErrorCode::kCorrupt, "snapshot payload has trailing bytes");
  }
  return decoded;
}

[[nodiscard]] int inspect(const Arguments& arguments) {
  int problems = 0;

  // The journal is read first. A coordinator that compacts between the two reads
  // then leaves a snapshot that covers more of the journal, never a gap.
  brf::RecoveryReport journal_report;
  const brf::Result<std::vector<brf::JournalRecord>> records = brf::read_journal_file(
      arguments.directory + "/fabric.brfjournal", brf::Store::Options{}.max_record_payload, &journal_report);
  brf::RecoveryReport snapshot_report;
  const brf::Result<std::string> snapshot =
      brf::read_snapshot_file(arguments.directory + "/fabric.brfsnap", &snapshot_report);

  Reservations reservations;
  if (snapshot) {
    brf::codec::SnapshotState state;
    const brf::Status decoded = decode_snapshot(snapshot.value(), state);
    if (!decoded) {
      std::printf("SNAPSHOT INVALID %s\n", decoded.error().message.c_str());
      ++problems;
    } else {
      std::printf("SNAPSHOT ok sequence=%llu bytes=%zu\n",
                  static_cast<unsigned long long>(snapshot_report.snapshot_sequence),
                  snapshot.value().size());
      for (const brf::ReservationRecord& record : state.reservations) reservations.put(record);
      for (const brf::ReservationRecord& record : state.retired) reservations.put(record);
    }
  } else if (snapshot.code() != brf::ErrorCode::kNotFound) {
    std::printf("SNAPSHOT INVALID %s\n", snapshot.error().message.c_str());
    ++problems;
  } else {
    std::printf("SNAPSHOT absent\n");
  }

  // A store that was only just compacted can be without a journal.
  const bool journal_absent = !records && records.code() == brf::ErrorCode::kNotFound && snapshot;
  if (!records && !journal_absent) {
    std::printf("JOURNAL INVALID %s\n", records.error().message.c_str());
    return 2;
  }
  const std::vector<brf::JournalRecord> none;
  const std::vector<brf::JournalRecord>& journal = records ? records.value() : none;
  if (journal_absent) {
    std::printf("JOURNAL absent\n");
  } else {
    std::printf("JOURNAL ok records=%zu last_sequence=%llu torn_tail=%d truncated_bytes=%llu\n",
                journal.size(), static_cast<unsigned long long>(journal_report.last_sequence),
                journal_report.torn_tail_truncated ? 1 : 0,
                static_cast<unsigned long long>(journal_report.truncated_bytes));
  }

  Counts counts;
  std::size_t shown_records = 0;
  std::uint64_t covered = snapshot_report.snapshot_sequence;
  if (!snapshot && snapshot.code() != brf::ErrorCode::kNotFound && !journal.empty()) {
    covered = journal.front().sequence.value() - 1;  // What the snapshot covers is unknown.
  }
  for (const brf::JournalRecord& record : journal) {
    const std::uint64_t sequence = record.sequence.value();
    const bool in_snapshot = sequence <= snapshot_report.snapshot_sequence;
    if (!in_snapshot) {
      if (sequence != covered + 1) {
        std::printf("JOURNAL INVALID records are missing between sequence %llu and sequence %llu\n",
                    static_cast<unsigned long long>(covered), static_cast<unsigned long long>(sequence));
        ++problems;
      }
      covered = sequence;
    }
    brf::codec::DurableRecord durable;
    const brf::Status status = brf::codec::decode_record(record.payload, record.kind, durable);
    if (!status) {
      std::printf("RECORD %llu INVALID %s\n", static_cast<unsigned long long>(sequence),
                  status.error().message.c_str());
      ++problems;
      continue;
    }
    ++counts.by_kind[brf::to_string(record.kind)];
    ++counts.records;
    counts.bytes += record.payload.size();
    if (!in_snapshot) reservations.apply(durable);
    if (arguments.records) {
      if (shown_records < arguments.limit) {
        std::printf("RECORD sequence=%llu kind=%s\n", static_cast<unsigned long long>(sequence),
                    brf::to_string(record.kind));
      } else if (shown_records == arguments.limit) {
        std::printf("RECORDS truncated at %zu\n", arguments.limit);
      }
      ++shown_records;
    }
  }
  for (const auto& pair : counts.by_kind) {
    std::printf("KIND %s %llu\n", pair.first.c_str(), static_cast<unsigned long long>(pair.second));
  }

  if (arguments.reservations) {
    std::size_t shown = 0;
    for (const brf::ReservationRecord& reservation : reservations.items()) {
      if (shown++ >= arguments.limit) {
        std::printf("RESERVATIONS truncated at %zu\n", arguments.limit);
        break;
      }
      std::printf("RESERVATION sequence=%s id=%s generation=%s state=%s applicability=%s amount=%lld\n",
                  brf::to_string(reservation.sequence).c_str(), reservation.id.to_hex().c_str(),
                  brf::to_string(reservation.generation).c_str(), brf::to_string(reservation.state),
                  brf::to_string(reservation.applicability),
                  static_cast<long long>(reservation.terms.amount.bps));
    }
  }

  std::printf("SUMMARY records=%llu payload_bytes=%llu problems=%d\n",
              static_cast<unsigned long long>(counts.records),
              static_cast<unsigned long long>(counts.bytes), problems);
  return problems == 0 ? 0 : 2;
}

}  // namespace

int main(int argc, char** argv) {
  Arguments arguments;
  const brf::Status parsed = parse_arguments(argc, argv, arguments);
  if (!parsed) {
    if (argc > 1) std::fprintf(stderr, "brf-inspect: %s\n", parsed.error().message.c_str());
    usage();
    return 1;
  }
  if (arguments.help) {
    usage();
    return 0;
  }
  const int result = inspect(arguments);
  if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
    std::fprintf(stderr, "brf-inspect: the report could not be written\n");
    return 2;
  }
  return result;
}
