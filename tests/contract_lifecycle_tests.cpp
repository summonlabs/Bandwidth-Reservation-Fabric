// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Reservation lifecycle, authority, recovery and queries: one case for each
// documented promise that was once broken.
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "brf/brf.hpp"
#include "support/fixtures.hpp"
#include "support/test_harness.hpp"

using namespace brf;  // NOLINT(google-build-using-namespace)
using namespace brf::test;

namespace {

constexpr std::int64_t kGbit = 1000000000LL;

[[nodiscard]] AttemptId attempt_of(std::uint64_t value) {
  return Identity128::derive(Identity128::from_hex("1234567890abcdef1234567890abcdef").value(), value);
}

/// A coordinator with bounds of its own on a store that survives a restart.
class Bench {
 public:
  explicit Bench(std::size_t max_history = 1000, std::size_t max_attempts = 1000)
      : clock_(std::make_shared<ManualClock>(Timestamp{kBaseEpochNs})) {
    config_.store_directory = directory_.str();
    config_.clock = clock_;
    config_.max_history_records = max_history;
    config_.max_attempts = max_attempts;
    reopen();
  }
  void reopen() {
    coordinator.reset();
    config_.boot_identity = Identity128::derive(claimant_a(), ++boots_);
    Result<std::unique_ptr<ReservationCoordinator>> opened = ReservationCoordinator::open(config_);
    if (!opened) std::abort();
    coordinator = std::move(opened.value());
  }
  /// The same state read back from a snapshot instead of the journal.
  [[nodiscard]] bool compact_and_reopen() {
    if (!coordinator->compact()) return false;
    reopen();
    return true;
  }
  void advance(std::int64_t ns) { clock_->advance(Duration{ns}); }
  [[nodiscard]] std::filesystem::path store_file(const char* name) const { return directory_.path() / name; }
  [[nodiscard]] FabricEpoch epoch() const { return coordinator->incarnation().epoch; }
  [[nodiscard]] codec::RequestContext as(const ClaimantId& claimant, std::uint64_t attempt,
                                         std::uint64_t generation = 1) const {
    return context_of(epoch(), claimant, ClaimantGeneration(generation), attempt_of(attempt));
  }
  [[nodiscard]] Status seed(std::int64_t capacity_bps = 100 * kGbit) {
    return seed_authority(*coordinator, epoch(), "r1", capacity_bps);
  }
  /// One authority statement about the named resources only.
  [[nodiscard]] Status declare(std::vector<ResourceCapacity> resources, std::uint64_t generation,
                               const std::vector<ResourceName>& withdrawals = {}) {
    CapacitySnapshot snapshot = snapshot_of(std::move(resources), generation, epoch());
    snapshot.complete = false;
    return coordinator->ingest_capacity(snapshot, withdrawals, as(claimant_a(), 900000 + generation));
  }
  /// Commits one reservation; the nil identity means it was not committed.
  [[nodiscard]] ReservationId commit(const ReservationTerms& terms, std::uint64_t attempt) {
    Result<CommitResult> outcome =
        coordinator->create_reservation(as(terms.claimant, attempt), terms, {}, false, {});
    if (!outcome || outcome.value().report.outcome != AdmissionOutcome::kCommittable) return {};
    return outcome.value().record.id;
  }
  [[nodiscard]] ReservationRecord record(const ReservationId& id, std::uint64_t generation = 0) {
    Result<ReservationRecord> found = coordinator->get_reservation(id, ReservationGeneration(generation));
    return found ? found.value() : ReservationRecord{};
  }
  [[nodiscard]] std::int64_t remaining(const char* resource, const Interval& window) {
    Result<std::vector<RemainingCapacity>> query = coordinator->query_remaining(name_of(resource), window);
    return query && !query.value().empty() ? query.value().front().remaining.bps : -1;
  }
  [[nodiscard]] bool consistent() {
    const std::vector<std::string> violations = coordinator->audit_invariants();
    for (const std::string& violation : violations) report_note(violation);
    return violations.empty();
  }

  std::unique_ptr<ReservationCoordinator> coordinator;

 private:
  std::shared_ptr<ManualClock> clock_;
  TempDir directory_;
  CoordinatorConfig config_;
  std::uint64_t boots_ = 0;
};

[[nodiscard]] Interval hours(std::int64_t from, std::int64_t to) {
  return window_of(kBaseEpochNs + from * kHour, kBaseEpochNs + to * kHour);
}

[[nodiscard]] ReservationTerms scavenger(std::int64_t amount, const Interval& window,
                                         const ClaimantId& claimant = claimant_a()) {
  return terms_of(claimant, ClaimantGeneration(1), "r1", amount, window, "fabric-default",
                  GuaranteeClass::kScavenger);
}

template <class T>
[[nodiscard]] ErrorCode code_of(const Result<T>& result) {
  return result ? ErrorCode::kOk : result.error().code;
}

}  // namespace

// --- recall -----------------------------------------------------------------

BRF_TEST(contract_lifecycle, a_recalled_reservation_keeps_its_capacity_through_the_grace) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(50 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.coordinator->recall_reservation(bench.as(claimant_b(), 2), id, ReservationGeneration(1),
                                                       Timestamp{kBaseEpochNs + 2 * kHour},
                                                       Duration{10 * kMinute}, false));
  // One minute into the grace the traffic still drains.
  bench.advance(2 * kHour + kMinute);
  const Interval draining = window_of(kBaseEpochNs + 2 * kHour + kMinute, kBaseEpochNs + 2 * kHour + 5 * kMinute);
  BRF_CHECK_EQ(bench.remaining("r1", draining), 50 * kGbit);
  BRF_CHECK(bench.record(id).state == ReservationState::kRecallPending);
  bench.reopen();
  BRF_CHECK_EQ(bench.remaining("r1", draining), 50 * kGbit);
  BRF_CHECK(bench.record(id).state == ReservationState::kRecallPending);
  BRF_CHECK(bench.consistent());
  bench.advance(10 * kMinute);
  BRF_CHECK(bench.record(id).state == ReservationState::kRevoked);
  BRF_CHECK_EQ(bench.remaining("r1", hours(3, 4)), 100 * kGbit);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_recall_without_delay_still_grants_the_grace) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId drained = bench.commit(scavenger(50 * kGbit, hours(0, 4)), 1);
  const ReservationId forced = bench.commit(scavenger(20 * kGbit, hours(0, 4)), 2);
  BRF_REQUIRE(!drained.is_nil() && !forced.is_nil());
  Result<LifecycleResult> recalled = bench.coordinator->recall_reservation(
      bench.as(claimant_b(), 3), drained, ReservationGeneration(1), Timestamp{}, Duration{10 * kMinute}, false);
  BRF_REQUIRE_OK(recalled);
  BRF_CHECK(recalled.value().record.state == ReservationState::kRecallPending);
  Result<LifecycleResult> ended = bench.coordinator->recall_reservation(
      bench.as(claimant_b(), 4), forced, ReservationGeneration(1), Timestamp{}, Duration{10 * kMinute}, true);
  BRF_REQUIRE_OK(ended);
  BRF_CHECK(ended.value().record.state == ReservationState::kRevoked);
  BRF_CHECK_EQ(bench.remaining("r1", window_of(kBaseEpochNs + kMinute, kBaseEpochNs + 2 * kMinute)), 50 * kGbit);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 2)), 100 * kGbit);
  bench.advance(11 * kMinute);
  BRF_CHECK(bench.record(drained).state == ReservationState::kRevoked);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, one_recall_is_counted_once) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(50 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.coordinator->recall_reservation(bench.as(claimant_b(), 2), id, ReservationGeneration(1),
                                                       Timestamp{kBaseEpochNs + 2 * kHour}, Duration{}, false));
  bench.advance(3 * kHour);
  BRF_CHECK(bench.record(id).state == ReservationState::kRevoked);
  BRF_CHECK_EQ(bench.coordinator->stats().recalls, std::uint64_t{1});
  BRF_CHECK_EQ(bench.coordinator->stats().revocations, std::uint64_t{1});
}

BRF_TEST(contract_lifecycle, a_pending_recall_cannot_be_postponed_over_other_commitments) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(60 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.coordinator->recall_reservation(bench.as(claimant_b(), 2), id, ReservationGeneration(1),
                                                       Timestamp{kBaseEpochNs + 2 * kHour}, Duration{}, false));
  // The capacity behind the recall is free and goes to somebody else.
  BRF_REQUIRE(!bench.commit(scavenger(80 * kGbit, hours(3, 5), claimant_b()), 3).is_nil());
  Result<LifecycleResult> later = bench.coordinator->recall_reservation(
      bench.as(claimant_b(), 4), id, ReservationGeneration(1), Timestamp{kBaseEpochNs + 5 * kHour}, Duration{},
      false);
  BRF_CHECK_EQ(code_of(later), ErrorCode::kIllegalTransition);
  BRF_CHECK_EQ(bench.remaining("r1", hours(3, 5)), 20 * kGbit);
  BRF_CHECK(bench.consistent());
  // Bringing it forward stays possible.
  BRF_CHECK(bench.coordinator
                ->recall_reservation(bench.as(claimant_b(), 5), id, ReservationGeneration(1),
                                     Timestamp{kBaseEpochNs + 90 * kMinute}, Duration{}, false)
                .has_value());
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_recall_grace_outside_the_timeline_is_refused) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(60 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  const Timestamp effect{kBaseEpochNs + 2 * kHour};
  Result<LifecycleResult> negative = bench.coordinator->recall_reservation(
      bench.as(claimant_b(), 2), id, ReservationGeneration(1), effect, Duration{-30 * kMinute}, false);
  BRF_CHECK_EQ(code_of(negative), ErrorCode::kInvalidInterval);
  Result<LifecycleResult> endless = bench.coordinator->recall_reservation(
      bench.as(claimant_b(), 3), id, ReservationGeneration(1), effect, Duration{INT64_MAX}, false);
  BRF_CHECK_EQ(code_of(endless), ErrorCode::kInvalidInterval);
  BRF_CHECK(bench.record(id).state == ReservationState::kCommitted);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 6)), 40 * kGbit);
}

// --- attempts ---------------------------------------------------------------

BRF_TEST(contract_lifecycle, an_attempt_is_not_replayed_for_another_operation) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(50 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  const ReservationGeneration first(1);
  // The attempt of the commit names the commit and nothing else.
  Result<LifecycleResult> revoked = bench.coordinator->revoke_reservation(bench.as(claimant_a(), 1), id, first);
  BRF_CHECK_EQ(code_of(revoked), ErrorCode::kConflict);
  Result<LifecycleResult> recalled = bench.coordinator->recall_reservation(
      bench.as(claimant_a(), 1), id, first, Timestamp{kBaseEpochNs + 2 * kHour}, Duration{}, false);
  BRF_CHECK_EQ(code_of(recalled), ErrorCode::kConflict);
  Result<LifecycleResult> released = bench.coordinator->release_reservation(bench.as(claimant_a(), 1), id, first);
  BRF_CHECK_EQ(code_of(released), ErrorCode::kConflict);
  BRF_CHECK(bench.record(id).state == ReservationState::kCommitted);
  Result<AttemptReconciliation> known =
      bench.coordinator->reconcile_attempt(bench.as(claimant_a(), 9), attempt_of(1));
  BRF_REQUIRE_OK(known);
  BRF_CHECK(known.value().known && known.value().committed);
}

BRF_TEST(contract_lifecycle, a_recall_attempt_stands_for_one_effect_instant) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(50 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  const auto recall_at = [&bench, &id](std::int64_t hour) {
    return bench.coordinator->recall_reservation(bench.as(claimant_b(), 2), id, ReservationGeneration(1),
                                                 Timestamp{kBaseEpochNs + hour * kHour}, Duration{}, false);
  };
  BRF_REQUIRE_OK(recall_at(4));
  BRF_CHECK_EQ(code_of(recall_at(3)), ErrorCode::kConflict);
  for (int round = 0; round < 2; ++round) {
    Result<LifecycleResult> again = recall_at(4);
    BRF_REQUIRE_OK(again);
    BRF_CHECK(again.value().replayed);
    BRF_CHECK(again.value().record.recall_effective_at == (Timestamp{kBaseEpochNs + 4 * kHour}));
    bench.reopen();
  }
}

BRF_TEST(contract_lifecycle, a_repeated_revalidation_returns_its_successor) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(40 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 80 * kGbit, 2)}, 2));
  for (int round = 0; round < 3; ++round) {
    Result<LifecycleResult> moved = bench.coordinator->revalidate_reservation(
        bench.as(claimant_a(), 2), id, ReservationGeneration(1), false);
    BRF_REQUIRE_OK(moved);
    BRF_CHECK_EQ(moved.value().record.generation.value(), std::uint64_t{2});
    BRF_CHECK_EQ(moved.value().replayed, round > 0);
    Result<AttemptReconciliation> known =
        bench.coordinator->reconcile_attempt(bench.as(claimant_a(), 9), attempt_of(2));
    BRF_REQUIRE_OK(known);
    BRF_CHECK(known.value().known && known.value().committed);
    BRF_CHECK_EQ(known.value().generation.value(), std::uint64_t{2});
    if (round == 1) bench.reopen();
  }
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 4)), 40 * kGbit);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, the_oldest_attempt_is_forgotten_first) {
  Bench bench(1000, 4);
  BRF_REQUIRE_OK(bench.seed());
  // Identities in falling order, so that age and identity order disagree.
  std::vector<AttemptId> attempts;
  for (std::uint64_t i = 0; i < 5; ++i) attempts.push_back(attempt_of(100 + i));
  std::sort(attempts.begin(), attempts.end(), [](const AttemptId& a, const AttemptId& b) { return b < a; });
  const auto commit = [&bench](const AttemptId& attempt) {
    codec::RequestContext context = bench.as(claimant_a(), 0);
    context.attempt = attempt;
    Result<CommitResult> outcome =
        bench.coordinator->create_reservation(context, scavenger(kGbit, hours(1, 2)), {}, false, {});
    return outcome.has_value() && outcome.value().report.outcome == AdmissionOutcome::kCommittable;
  };
  for (std::size_t i = 0; i < 4; ++i) BRF_REQUIRE(commit(attempts[i]));
  BRF_REQUIRE(bench.compact_and_reopen());
  BRF_REQUIRE(commit(attempts[4]));
  for (std::size_t i = 0; i < 5; ++i) {
    Result<AttemptReconciliation> known =
        bench.coordinator->reconcile_attempt(bench.as(claimant_a(), 0), attempts[i]);
    BRF_REQUIRE_OK(known);
    BRF_CHECK_EQ(known.value().known, i > 0);
  }
}

// --- applicability ----------------------------------------------------------

BRF_TEST(contract_lifecycle, a_replaced_policy_stays_a_reason_to_revalidate) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(40 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  PolicyRecord changed = permissive_policy("fabric-default", 2);
  changed.allow_recall_guaranteed = true;
  BRF_REQUIRE_OK(bench.coordinator->ingest_policy(changed, bench.as(claimant_a(), 2)));
  const auto marked = [&bench, &id]() {
    const ReservationRecord record = bench.record(id);
    return record.applicability == Applicability::kRevalidationRequired &&
           record.applicability_reason == ApplicabilityReason::kPolicyMaterialChange;
  };
  BRF_CHECK(marked());
  BRF_REQUIRE_OK(bench.coordinator->reconcile_lifecycle(bench.as(claimant_a(), 3)));
  BRF_CHECK(marked());
  bench.reopen();
  BRF_CHECK(marked());
  BRF_REQUIRE(bench.compact_and_reopen());
  BRF_CHECK(marked());
  BRF_REQUIRE_OK(bench.coordinator->revalidate_reservation(bench.as(claimant_a(), 4), id,
                                                           ReservationGeneration(1), false));
  BRF_CHECK(bench.record(id).applicability == Applicability::kCurrent);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_binding_declared_stale_stays_stale) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(60 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  PolicyRecord changed = permissive_policy("fabric-default", 2);
  changed.allow_recall_guaranteed = true;
  BRF_REQUIRE_OK(bench.coordinator->ingest_policy(changed, bench.as(claimant_a(), 2)));
  BRF_REQUIRE_OK(bench.coordinator->revalidate_reservation(bench.as(claimant_a(), 3), id,
                                                           ReservationGeneration(1), true));
  // Its capacity is free and committed to somebody else.
  BRF_REQUIRE(!bench.commit(scavenger(80 * kGbit, hours(1, 6), claimant_b()), 4).is_nil());
  BRF_REQUIRE_OK(bench.coordinator->reconcile_lifecycle(bench.as(claimant_a(), 5)));
  BRF_CHECK(bench.record(id).applicability == Applicability::kStale);
  PolicyRecord again = permissive_policy("fabric-default", 3);
  BRF_REQUIRE_OK(bench.coordinator->ingest_policy(again, bench.as(claimant_a(), 6)));
  BRF_CHECK(bench.record(id).applicability == Applicability::kStale);
  bench.reopen();
  BRF_CHECK(bench.record(id).applicability == Applicability::kStale);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 6)), 20 * kGbit);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_stale_reservation_expires_with_its_interval) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(60 * kGbit, hours(1, 2)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 50 * kGbit, 2)}, 2));
  BRF_REQUIRE_OK(bench.coordinator->revalidate_reservation(bench.as(claimant_a(), 2), id,
                                                           ReservationGeneration(1), true));
  bench.advance(3 * kHour);
  BRF_CHECK(bench.record(id).state == ReservationState::kExpired);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, automatic_revalidation_marks_what_it_cannot_move) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  PolicyRecord automatic = permissive_policy("automatic");
  automatic.auto_revalidate_on_generation_change = true;
  BRF_REQUIRE_OK(bench.coordinator->ingest_policy(automatic, bench.as(claimant_a(), 90)));
  ReservationTerms terms = scavenger(60 * kGbit, hours(1, 4));
  terms.policy = policy_of("automatic");
  const ReservationId id = bench.commit(terms, 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 50 * kGbit, 2)}, 2));
  const ReservationRecord record = bench.record(id);
  BRF_CHECK_EQ(record.generation.value(), std::uint64_t{1});
  BRF_CHECK(record.applicability == Applicability::kRevalidationRequired);
  BRF_CHECK(record.applicability_reason == ApplicabilityReason::kResourceGenerationChanged);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 4)), 50 * kGbit);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_revalidation_keeps_a_pending_recall) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(40 * kGbit, hours(1, 6)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_REQUIRE_OK(bench.coordinator->recall_reservation(bench.as(claimant_b(), 2), id, ReservationGeneration(1),
                                                       Timestamp{kBaseEpochNs + 3 * kHour}, Duration{}, false));
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 80 * kGbit, 2)}, 2));
  Result<LifecycleResult> moved = bench.coordinator->revalidate_reservation(
      bench.as(claimant_a(), 3), id, ReservationGeneration(1), false);
  BRF_REQUIRE_OK(moved);
  BRF_CHECK(moved.value().record.state == ReservationState::kRecallPending);
  BRF_CHECK_EQ(bench.remaining("r1", hours(3, 6)), 80 * kGbit);
  bench.advance(4 * kHour);
  BRF_CHECK(bench.record(id).state == ReservationState::kRevoked);
  BRF_CHECK(bench.consistent());
}

// --- authority ingestion ----------------------------------------------------

BRF_TEST(contract_lifecycle, a_refused_capacity_snapshot_changes_nothing) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r2", 50 * kGbit, 1)}, 2));
  const ReservationId id = bench.commit(scavenger(40 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  // r1 moves on, but r2 contradicts what its generation already said.
  Status refused = bench.declare({capacity_of("r1", 10 * kGbit, 2), capacity_of("r2", 60 * kGbit, 1)}, 3);
  BRF_CHECK_EQ(refused.code(), ErrorCode::kConflict);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 4)), 60 * kGbit);
  BRF_CHECK_EQ(bench.coordinator->stats().generation_advances, std::uint64_t{0});
  BRF_CHECK(bench.record(id).applicability == Applicability::kCurrent);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_refused_path_snapshot_changes_nothing) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const auto path = [](const char* name, std::uint64_t generation, bool retired) {
    PathAuthority authority;
    authority.path = path_of(name);
    authority.generation = PathAuthorityGeneration(generation);
    authority.components = {name_of("r1")};
    authority.retired = retired;
    return authority;
  };
  PathAuthoritySnapshot snapshot;
  snapshot.id = attempt_of(500);
  snapshot.generation = CapacitySnapshotGeneration(1);
  snapshot.fabric_epoch = bench.epoch();
  snapshot.paths = {path("path-a", 1, false), path("path-b", 1, false)};
  BRF_REQUIRE_OK(bench.coordinator->ingest_paths(snapshot, bench.as(claimant_a(), 90)));
  ReservationTerms terms = scavenger(10 * kGbit, hours(1, 4));
  terms.binding_kind = BindingKind::kPath;
  terms.resources.clear();
  terms.path = path_of("path-a");
  // path-a would be retired, but path-b contradicts its own generation.
  snapshot.id = attempt_of(501);
  snapshot.generation = CapacitySnapshotGeneration(2);
  snapshot.paths = {path("path-a", 2, true), path("path-b", 1, true)};
  Status refused = bench.coordinator->ingest_paths(snapshot, bench.as(claimant_a(), 91));
  BRF_CHECK_EQ(refused.code(), ErrorCode::kConflict);
  BRF_CHECK(!bench.commit(terms, 1).is_nil());
}

BRF_TEST(contract_lifecycle, a_returning_resource_reports_the_overcommit_beside_it) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r2", 100 * kGbit, 1)}, 2));
  ReservationTerms both = scavenger(60 * kGbit, hours(1, 4));
  both.resources.push_back(name_of("r2"));
  BRF_REQUIRE(!bench.commit(both, 1).is_nil());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 100 * kGbit, 1)}, 3, {name_of("r2")}));
  // While r2 is gone the first commitment consumes nothing, also not on r1.
  BRF_REQUIRE(!bench.commit(scavenger(80 * kGbit, hours(1, 4), claimant_b()), 2).is_nil());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r2", 100 * kGbit, 1)}, 4));
  Result<OvercommitReport> report = bench.coordinator->overcommit_report();
  BRF_REQUIRE_OK(report);
  BRF_REQUIRE(report.value().entries.size() == 1);
  BRF_CHECK(report.value().entries.front().resource == name_of("r1"));
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, the_capacity_generation_in_force_survives_a_snapshot) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 90 * kGbit, 2)}, 7));
  BRF_REQUIRE(bench.compact_and_reopen());
  const ReservationId id = bench.commit(scavenger(10 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  BRF_CHECK_EQ(bench.record(id).authority.capacity_generation.value(), std::uint64_t{7});
}

// --- fences and holds -------------------------------------------------------

BRF_TEST(contract_lifecycle, a_claimant_fence_survives_a_snapshot) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  BRF_REQUIRE_OK(bench.coordinator->fence(bench.as(claimant_b(), 1), claimant_a(), ClaimantGeneration(1),
                                          PublisherBootId{}, SessionId{}, true));
  BRF_REQUIRE(bench.compact_and_reopen());
  Result<CommitResult> refused = bench.coordinator->create_reservation(
      bench.as(claimant_a(), 2), scavenger(kGbit, hours(1, 2)), {}, false, {});
  BRF_CHECK_EQ(code_of(refused), ErrorCode::kFencedClaimant);
}

BRF_TEST(contract_lifecycle, a_fence_returns_the_holds_it_names) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const Timestamp deadline{kBaseEpochNs + 4 * kSecond};
  BRF_REQUIRE_OK(bench.coordinator->acquire_hold(bench.as(claimant_a(), 1), scavenger(30 * kGbit, hours(1, 2)),
                                                 deadline));
  BRF_REQUIRE_OK(bench.coordinator->acquire_hold(bench.as(claimant_b(), 2),
                                                 scavenger(20 * kGbit, hours(1, 2), claimant_b()), deadline));
  // Everything claimant a held below generation two.
  BRF_REQUIRE_OK(bench.coordinator->fence(bench.as(claimant_b(), 3), claimant_a(), ClaimantGeneration(2),
                                          PublisherBootId{}, SessionId{}, false));
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 2)), 80 * kGbit);
  // The whole identity of claimant b, whatever generation it carries.
  BRF_REQUIRE_OK(bench.coordinator->fence(bench.as(claimant_a(), 4), claimant_b(), ClaimantGeneration(1),
                                          PublisherBootId{}, SessionId{}, true));
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 2)), 100 * kGbit);
  // A request that leaves the fenced claimant out of its context is still its request.
  codec::RequestContext unnamed = bench.as(claimant_a(), 5);
  unnamed.claimant = ClaimantId{};
  Result<codec::HoldRecord> hidden = bench.coordinator->acquire_hold(
      unnamed, scavenger(kGbit, hours(1, 2), claimant_b()), deadline);
  BRF_CHECK_EQ(code_of(hidden), ErrorCode::kFencedClaimant);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_repeated_hold_request_keeps_the_hold) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const Timestamp deadline{kBaseEpochNs + 4 * kSecond};
  const ReservationTerms terms = scavenger(30 * kGbit, hours(1, 2));
  Result<codec::HoldRecord> first = bench.coordinator->acquire_hold(bench.as(claimant_a(), 1), terms, deadline);
  BRF_REQUIRE_OK(first);
  Result<codec::HoldRecord> again = bench.coordinator->acquire_hold(bench.as(claimant_a(), 1), terms, deadline);
  BRF_CHECK_EQ(code_of(again), ErrorCode::kOk);
  BRF_CHECK(again.has_value() && again.value().id == first.value().id);
  Result<codec::HoldRecord> other = bench.coordinator->acquire_hold(
      bench.as(claimant_a(), 1), scavenger(31 * kGbit, hours(1, 2)), deadline);
  BRF_CHECK_EQ(code_of(other), ErrorCode::kConflict);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 2)), 70 * kGbit);
  BRF_CHECK(bench.consistent());
  // A hold that ended is not brought back by its own request.
  BRF_REQUIRE_OK(bench.coordinator->release_hold(bench.as(claimant_a(), 2), first.value().id, HoldGeneration(1)));
  BRF_CHECK_EQ(code_of(bench.coordinator->acquire_hold(bench.as(claimant_a(), 1), terms, deadline)),
               ErrorCode::kAlreadyExists);
  BRF_CHECK_EQ(bench.remaining("r1", hours(1, 2)), 100 * kGbit);
}

BRF_TEST(contract_lifecycle, transient_and_durable_authority_belong_to_their_owner) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const Timestamp deadline{kBaseEpochNs + 4 * kSecond};
  const ReservationTerms terms = scavenger(30 * kGbit, hours(1, 2));
  Result<codec::HoldRecord> foreign = bench.coordinator->acquire_hold(bench.as(claimant_b(), 1), terms, deadline);
  BRF_CHECK_EQ(code_of(foreign), ErrorCode::kAuthorityRequired);
  Result<codec::HoldRecord> hold = bench.coordinator->acquire_hold(bench.as(claimant_a(), 2), terms, deadline);
  BRF_REQUIRE_OK(hold);
  codec::RequestContext bootless = bench.as(claimant_b(), 3);
  bootless.publisher_boot = PublisherBootId{};
  BRF_CHECK_EQ(code_of(bench.coordinator->release_hold(bootless, hold.value().id, HoldGeneration(1))),
               ErrorCode::kAuthorityRequired);
  const ReservationId id = bench.commit(terms, 4);
  BRF_REQUIRE(!id.is_nil());
  codec::RequestContext unnamed = bench.as(claimant_b(), 5);
  unnamed.claimant = ClaimantId{};
  BRF_CHECK_EQ(code_of(bench.coordinator->release_reservation(unnamed, id, ReservationGeneration(1))),
               ErrorCode::kAuthorityRequired);
  BRF_CHECK(bench.record(id).state == ReservationState::kCommitted);
}

BRF_TEST(contract_lifecycle, ended_holds_do_not_pile_up) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  for (std::uint64_t i = 0; i < 4200; ++i) {
    Result<codec::HoldRecord> hold = bench.coordinator->acquire_hold(
        bench.as(claimant_a(), 1000 + i), scavenger(kGbit, hours(1, 2)), Timestamp{kBaseEpochNs + 4 * kSecond});
    BRF_REQUIRE_OK(hold);
    BRF_REQUIRE_OK(bench.coordinator->release_hold(bench.as(claimant_a(), 1), hold.value().id, HoldGeneration(1)));
  }
  BRF_CHECK(bench.coordinator->holds().size() <= 4096);
}

// --- recovery ---------------------------------------------------------------

BRF_TEST(contract_lifecycle, a_retired_reservation_is_still_retired_after_a_restart) {
  Bench bench(1);
  BRF_REQUIRE_OK(bench.seed());
  std::vector<ReservationId> ids;
  for (std::uint64_t i = 0; i < 3; ++i) {
    ids.push_back(bench.commit(scavenger(kGbit, hours(1, 2)), 10 + i));
    BRF_REQUIRE(!ids.back().is_nil());
    BRF_REQUIRE_OK(bench.coordinator->release_reservation(bench.as(claimant_a(), 20 + i), ids.back(),
                                                          ReservationGeneration(1)));
  }
  BRF_REQUIRE_OK(bench.coordinator->reconcile_lifecycle(bench.as(claimant_a(), 30)));
  const std::size_t tracked = bench.coordinator->stats().tracked_reservations;
  BRF_CHECK_EQ(tracked, std::size_t{1});
  for (int round = 0; round < 3; ++round) {
    BRF_CHECK(bench.record(ids[0]).state == ReservationState::kRetired);
    BRF_CHECK(bench.record(ids[1]).state == ReservationState::kRetired);
    BRF_CHECK(bench.record(ids[2]).state == ReservationState::kReleased);
    BRF_CHECK_EQ(bench.coordinator->stats().tracked_reservations, tracked);
    // An archived generation never answers for one that does not exist.
    BRF_CHECK_EQ(code_of(bench.coordinator->get_reservation(ids[0], ReservationGeneration(9))),
                 ErrorCode::kNotFound);
    if (round == 0) {
      bench.reopen();
    } else {
      BRF_REQUIRE(bench.compact_and_reopen());
    }
  }
  // The identity stays used, and the release stays answered.
  Result<CommitResult> reused = bench.coordinator->create_reservation(
      bench.as(claimant_a(), 40), scavenger(kGbit, hours(1, 2)), ids[0], false, {});
  BRF_CHECK_EQ(code_of(reused), ErrorCode::kConflict);
  Result<LifecycleResult> again =
      bench.coordinator->release_reservation(bench.as(claimant_a(), 20), ids[0], ReservationGeneration(1));
  BRF_REQUIRE_OK(again);
  BRF_CHECK(again.value().replayed);
  BRF_CHECK(bench.consistent());
}

BRF_TEST(contract_lifecycle, a_state_change_reads_the_same_after_a_restart) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId released = bench.commit(scavenger(kGbit, hours(1, 4)), 1);
  const ReservationId moved = bench.commit(scavenger(kGbit, hours(1, 4)), 2);
  BRF_REQUIRE(!released.is_nil() && !moved.is_nil());
  bench.advance(kHour);
  BRF_REQUIRE_OK(bench.coordinator->release_reservation(bench.as(claimant_a(), 3), released,
                                                        ReservationGeneration(1)));
  BRF_REQUIRE_OK(bench.declare({capacity_of("r1", 90 * kGbit, 2)}, 2));
  BRF_REQUIRE_OK(bench.coordinator->revalidate_reservation(bench.as(claimant_a(), 4), moved,
                                                           ReservationGeneration(1), false));
  const auto reconciled = [&bench]() {
    Result<AttemptReconciliation> known =
        bench.coordinator->reconcile_attempt(bench.as(claimant_a(), 9), attempt_of(3));
    return known ? known.value().sequence.value() : std::uint64_t{0};
  };
  const ReservationRecord release_before = bench.record(released, 1);
  const ReservationRecord moved_before = bench.record(moved, 1);
  const std::uint64_t sequence_before = reconciled();
  BRF_CHECK(release_before.last_provenance.attempt == attempt_of(3));
  BRF_CHECK(release_before.activated_at == (Timestamp{kBaseEpochNs + kHour}));
  bench.advance(kMinute);
  bench.reopen();
  const ReservationRecord release_after = bench.record(released, 1);
  const ReservationRecord moved_after = bench.record(moved, 1);
  BRF_CHECK(release_after.last_provenance == release_before.last_provenance);
  BRF_CHECK(release_after.sequence == release_before.sequence);
  BRF_CHECK(release_after.activated_at == release_before.activated_at);
  BRF_CHECK(moved_after.terminated_at == moved_before.terminated_at);
  BRF_CHECK(moved_after.last_provenance == moved_before.last_provenance);
  BRF_CHECK_EQ(reconciled(), sequence_before);
  BRF_CHECK(sequence_before != 0);
}

BRF_TEST(contract_lifecycle, a_failed_compaction_does_not_fail_the_durable_change) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(kGbit, hours(1, 2)), 1);
  BRF_REQUIRE(!id.is_nil());
  // Large statements make the journal due for compaction.
  std::uint64_t generation = 1;
  while (bench.coordinator->stats().journal_bytes < 9U * 1024U * 1024U) {
    ++generation;
    std::vector<ResourceCapacity> resources;
    for (std::uint64_t i = 0; i < 4000; ++i) {
      const std::string name = "a-rather-long-name-of-one-resource-" + std::to_string(i);
      resources.push_back(capacity_of(name.c_str(), kGbit, generation));
    }
    BRF_REQUIRE_OK(bench.declare(std::move(resources), generation));
  }
  // A folder that is not empty stands where the snapshot has to go.
  const std::filesystem::path snapshot = bench.store_file("fabric.brfsnap");
  std::filesystem::create_directory(snapshot);
  std::ofstream(snapshot / "occupied") << "x";
  bench.advance(3 * kHour);
  Result<LifecycleResult> expired = bench.coordinator->reconcile_lifecycle(bench.as(claimant_a(), 2));
  BRF_CHECK_EQ(code_of(expired), ErrorCode::kOk);
  BRF_CHECK(expired.has_value() && expired.value().transitions == 1);
  BRF_CHECK(!bench.coordinator->compact());
  std::filesystem::remove_all(snapshot);
  BRF_REQUIRE_OK(bench.coordinator->reconcile_lifecycle(bench.as(claimant_a(), 3)));
  BRF_CHECK(bench.coordinator->stats().journal_bytes < 1024U * 1024U);
  bench.reopen();
  BRF_CHECK(bench.record(id).state == ReservationState::kExpired);
}

// --- queries ----------------------------------------------------------------

BRF_TEST(contract_lifecycle, a_reservation_amended_twice_is_not_a_lineage_cycle) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(10 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  for (std::uint64_t generation = 1; generation < 4; ++generation) {
    ReservationTerms terms = scavenger(static_cast<std::int64_t>(10 + generation) * kGbit, hours(1, 4));
    BRF_REQUIRE_OK(bench.coordinator->amend_reservation(bench.as(claimant_a(), 1 + generation), id,
                                                        ReservationGeneration(generation), terms, false));
    BRF_CHECK(bench.consistent());
  }
}

BRF_TEST(contract_lifecycle, a_lineage_cut_by_retirement_says_so) {
  Bench bench(1);
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(10 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  for (std::uint64_t generation = 1; generation < 5; ++generation) {
    BRF_REQUIRE_OK(bench.coordinator->amend_reservation(
        bench.as(claimant_a(), 1 + generation), id, ReservationGeneration(generation),
        scavenger(static_cast<std::int64_t>(10 + generation) * kGbit, hours(1, 4)), false));
  }
  Result<LineageView> lineage = bench.coordinator->query_lineage(id, ReservationGeneration(0));
  BRF_REQUIRE_OK(lineage);
  BRF_CHECK_EQ(lineage.value().ancestry.size(), std::size_t{1});
  BRF_CHECK(lineage.value().truncated);
}

BRF_TEST(contract_lifecycle, a_resource_query_without_history_lists_live_reservations_only) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId kept = bench.commit(scavenger(10 * kGbit, hours(1, 4)), 1);
  const ReservationId ended = bench.commit(scavenger(10 * kGbit, hours(1, 4)), 2);
  BRF_REQUIRE(!kept.is_nil() && !ended.is_nil());
  BRF_REQUIRE_OK(bench.coordinator->release_reservation(bench.as(claimant_a(), 3), ended,
                                                        ReservationGeneration(1)));
  Result<std::vector<ReservationRecord>> live =
      bench.coordinator->query_resource(name_of("r1"), hours(1, 4), false);
  BRF_REQUIRE_OK(live);
  BRF_REQUIRE(live.value().size() == 1);
  BRF_CHECK(live.value().front().id == kept);
  Result<std::vector<ReservationRecord>> all = bench.coordinator->query_resource(name_of("r1"), hours(1, 4), true);
  BRF_REQUIRE_OK(all);
  BRF_CHECK_EQ(all.value().size(), std::size_t{2});
}

BRF_TEST(contract_lifecycle, a_query_returns_every_reservation) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  PolicyRecord wide = permissive_policy("wide");
  wide.max_series_members = 4096;
  BRF_REQUIRE_OK(bench.coordinator->ingest_policy(wide, bench.as(claimant_a(), 90)));
  for (std::uint64_t series = 0; series < 2; ++series) {
    ReservationTerms terms = scavenger(kGbit, window_of(kBaseEpochNs + kHour, kBaseEpochNs + kHour + kSecond));
    terms.policy = policy_of("wide");
    terms.recurrence.enabled = true;
    terms.recurrence.period = Duration{kMinute};
    terms.recurrence.count = 2100;
    BRF_REQUIRE(!bench.commit(terms, 1 + series).is_nil());
  }
  Result<std::vector<ReservationRecord>> claimed = bench.coordinator->query_claimant(claimant_a(), false);
  BRF_REQUIRE_OK(claimed);
  BRF_CHECK_EQ(claimed.value().size(), std::size_t{4200});
  Result<std::vector<ReservationRecord>> bound =
      bench.coordinator->query_resource(name_of("r1"), hours(0, 1000), false);
  BRF_REQUIRE_OK(bound);
  BRF_CHECK_EQ(bound.value().size(), std::size_t{4200});
}

BRF_TEST(contract_lifecycle, an_explanation_covers_the_whole_series) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId obstacle = bench.commit(scavenger(80 * kGbit, hours(3, 4), claimant_b()), 1);
  BRF_REQUIRE(!obstacle.is_nil());
  ReservationTerms terms = scavenger(40 * kGbit, hours(1, 2));
  terms.recurrence.enabled = true;
  terms.recurrence.period = Duration{kHour};
  terms.recurrence.count = 4;
  BRF_REQUIRE(bench.commit(terms, 2).is_nil());
  Result<AdmissionReport> report = bench.coordinator->explain_conflicts(terms, {});
  BRF_REQUIRE_OK(report);
  BRF_CHECK(report.value().outcome == AdmissionOutcome::kInsufficientCapacity);
  BRF_REQUIRE(report.value().conflicts.entries.size() == 1);
  BRF_CHECK(report.value().conflicts.entries.front().id == obstacle);
}

BRF_TEST(contract_lifecycle, a_conflict_shows_the_state_of_the_reservation) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  const ReservationId id = bench.commit(scavenger(80 * kGbit, hours(1, 4)), 1);
  BRF_REQUIRE(!id.is_nil());
  bench.advance(kHour);
  BRF_REQUIRE(bench.record(id).state == ReservationState::kActive);
  Result<AdmissionReport> report =
      bench.coordinator->explain_conflicts(scavenger(40 * kGbit, hours(2, 3), claimant_b()), {});
  BRF_REQUIRE_OK(report);
  BRF_REQUIRE(report.value().conflicts.entries.size() == 1);
  BRF_CHECK(report.value().conflicts.entries.front().state == ReservationState::kActive);
}

BRF_TEST(contract_lifecycle, an_unknown_resource_has_no_timeline) {
  Bench bench;
  BRF_REQUIRE_OK(bench.seed());
  BRF_CHECK_EQ(code_of(bench.coordinator->query_timeline(name_of("nowhere"), hours(1, 2), 16)),
               ErrorCode::kNotFound);
  BRF_CHECK_EQ(code_of(bench.coordinator->query_timeline(name_of("r1"), hours(1, 2), 16)), ErrorCode::kOk);
}
