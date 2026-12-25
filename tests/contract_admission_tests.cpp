// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Documented promises of admission, amendment, capacity, policy and the index.
#include <algorithm>
#include <filesystem>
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
  return Identity128::derive(Identity128::from_hex("0badc0de0badc0de0badc0de0badc0de").value(), value);
}

[[nodiscard]] codec::RequestContext ctx(ReservationCoordinator& coordinator, const ClaimantId& claimant,
                                        std::uint64_t attempt, std::uint64_t claimant_generation = 1) {
  return context_of(coordinator.incarnation().epoch, claimant, ClaimantGeneration(claimant_generation),
                    attempt_of(attempt));
}

[[nodiscard]] codec::RequestContext authority(ReservationCoordinator& coordinator) {
  codec::RequestContext context;
  context.actor = actor_of("brf-authority");
  context.publisher = Identity128::from_hex("aabbccddeeff00112233445566778899").value();
  context.publisher_boot = Identity128::from_hex("99887766554433221100ffeeddccbbaa").value();
  context.asserted_epoch = coordinator.incarnation().epoch;
  context.attempt = attempt_of(900000);
  context.reason = "authority";
  return context;
}

[[nodiscard]] Interval hours(std::int64_t start, std::int64_t end) {
  return window_of(kBaseEpochNs + start * kHour, kBaseEpochNs + end * kHour);
}

[[nodiscard]] ReservationTerms terms(const ClaimantId& claimant, const char* resource, std::int64_t gbit,
                                     Interval window, const char* policy = "fabric-default",
                                     GuaranteeClass guarantee = GuaranteeClass::kGuaranteed) {
  return terms_of(claimant, ClaimantGeneration(1), resource, gbit * kGbit, window, policy, guarantee);
}

[[nodiscard]] ReservationTerms series_terms(std::int64_t gbit, std::uint32_t count) {
  ReservationTerms result = terms(claimant_a(), "r1", gbit,
                                  window_of(kBaseEpochNs + kHour, kBaseEpochNs + 90 * kMinute));
  result.recurrence.enabled = true;
  result.recurrence.period = Duration{kHour};
  result.recurrence.count = count;
  return result;
}

[[nodiscard]] Result<CommitResult> commit(ReservationCoordinator& coordinator, std::uint64_t attempt,
                                          const ReservationTerms& requested, bool dry_run = false) {
  return coordinator.create_reservation(ctx(coordinator, requested.claimant, attempt), requested, {}, dry_run,
                                        {});
}

[[nodiscard]] bool committed(const Result<CommitResult>& result) {
  return result && result.value().report.outcome == AdmissionOutcome::kCommittable;
}

[[nodiscard]] Result<AmendmentResult> amend(ReservationCoordinator& coordinator, std::uint64_t attempt,
                                            const ReservationRecord& record,
                                            const ReservationTerms& requested) {
  return coordinator.amend_reservation(ctx(coordinator, requested.claimant, attempt), record.id,
                                       record.generation, requested, false);
}

[[nodiscard]] ReservationState state_of(ReservationCoordinator& coordinator, const ReservationId& id,
                                        std::uint64_t generation = 0) {
  Result<ReservationRecord> record = coordinator.get_reservation(id, ReservationGeneration(generation));
  return record ? record.value().state : ReservationState::kDeclared;
}

[[nodiscard]] std::int64_t remaining(ReservationCoordinator& coordinator, const char* resource,
                                     Interval window) {
  Result<std::vector<RemainingCapacity>> answer = coordinator.query_remaining(name_of(resource), window);
  return answer && !answer.value().empty() ? answer.value().front().remaining.bps / kGbit : -1;
}

[[nodiscard]] bool emergency_active(ReservationCoordinator& coordinator) {
  Result<OvercommitReport> report = coordinator.overcommit_report();
  return report && report.value().emergency_active;
}

void check_audit(ReservationCoordinator& coordinator) {
  for (const std::string& violation : coordinator.audit_invariants()) {
    report_failure(__FILE__, __LINE__, "violation: " + violation);
  }
}

[[nodiscard]] PolicyRecord preempting_policy(std::uint32_t victims) {
  PolicyRecord policy = permissive_policy("preempting");
  policy.allow_preemption_on_commit = true;
  policy.max_preemption_victims = victims;
  return policy;
}

[[nodiscard]] PolicyRecord overcommitting_policy(std::int64_t allowance_gbit) {
  PolicyRecord policy = permissive_policy("overcommitting");
  policy.allow_overcommit = true;
  policy.overcommit_allowance = Bandwidth{allowance_gbit * kGbit};
  return policy;
}

/// A coordinator with bounds of its own on a manual clock.
struct Bounded {
  explicit Bounded(const CoordinatorConfig& bounds) : clock(std::make_shared<ManualClock>(Timestamp{kBaseEpochNs})) {
    CoordinatorConfig config = bounds;
    config.store_directory = directory.str();
    config.clock = clock;
    Result<std::unique_ptr<ReservationCoordinator>> opened = ReservationCoordinator::open(config);
    if (opened) coordinator = std::move(opened.value());
  }
  std::shared_ptr<ManualClock> clock;
  TempDir directory;
  std::unique_ptr<ReservationCoordinator> coordinator;
};

}  // namespace

// --- closure ----------------------------------------------------------------
BRF_TEST(contract_admission, full_scale_resource_refuses_a_second_commitment) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", kMaxBandwidthBps));
  ReservationTerms whole = terms(claimant_a(), "r1", 1, hours(1, 2));
  whole.amount = Bandwidth{kMaxBandwidthBps};
  BRF_REQUIRE(committed(commit(core, 1, whole)));
  Result<CommitResult> second = commit(core, 2, terms(claimant_b(), "r1", 50, hours(1, 2)));
  BRF_REQUIRE_OK(second);
  BRF_CHECK(second.value().report.outcome == AdmissionOutcome::kInsufficientCapacity);
  check_audit(core);
}

BRF_TEST(contract_admission, refusal_names_the_resource_that_caused_it) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE(committed(commit(core, 1, terms(claimant_a(), "r1", 90, hours(1, 2)))));
  // r1 shrinks below its obligations; r2 is under maintenance.
  ResourceCapacity maintained = capacity_of("r2", 100 * kGbit, 1);
  MaintenanceWindow works;
  works.interval = hours(1, 2);
  works.reason = "planned works";
  maintained.maintenance.push_back(works);
  BRF_REQUIRE_OK(core.ingest_capacity(
      snapshot_of({capacity_of("r1", 5 * kGbit, 2), maintained}, 2, fixture.epoch()), {}, authority(core)));
  BRF_REQUIRE(emergency_active(core));
  ReservationTerms both = terms(claimant_b(), "r1", 1, hours(1, 2));
  both.resources.push_back(name_of("r2"));
  Result<CommitResult> refused = commit(core, 2, both);
  BRF_REQUIRE_OK(refused);
  BRF_CHECK(refused.value().report.outcome == AdmissionOutcome::kPolicyRejected);
  BRF_CHECK(refused.value().report.explanation.find("'r2' is under maintenance") != std::string::npos);
  BRF_CHECK(refused.value().report.explanation.find("emergency") == std::string::npos);
}

BRF_TEST(contract_admission, cut_explanation_says_so) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  PolicyRecord policy = permissive_policy("terse");
  policy.max_explanation_bytes = 128;
  BRF_REQUIRE_OK(core.ingest_policy(policy, authority(core)));
  Result<CommitResult> accepted = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2), "terse"));
  BRF_REQUIRE(committed(accepted));
  const std::string& text = accepted.value().report.explanation;
  BRF_CHECK(text.size() <= 128);
  BRF_CHECK(text.find("[truncated]") != std::string::npos);
}

BRF_TEST(contract_admission, conflict_set_does_not_depend_on_history) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  PolicyRecord policy = permissive_policy("narrow");
  policy.max_conflict_set = 2;
  BRF_REQUIRE_OK(fixture.coordinator->ingest_policy(policy, authority(*fixture.coordinator)));
  for (std::uint64_t i = 0; i < 6; ++i) {
    BRF_REQUIRE(committed(commit(*fixture.coordinator, 10 + i,
                                 terms(Identity128::derive(claimant_a(), i), "r1", 10, hours(1, 2)))));
  }
  const ReservationTerms request = terms(claimant_b(), "r1", 90, hours(1, 2), "narrow");
  Result<AdmissionReport> before = fixture.coordinator->explain_conflicts(request, {});
  BRF_REQUIRE_OK(before);
  BRF_REQUIRE(before.value().conflicts.entries.size() == 2);
  BRF_CHECK(before.value().conflicts.truncated);
  BRF_CHECK_EQ(before.value().conflicts.total_considered, std::size_t{6});
  // An evaluation that leaves out one holder puts it back unchanged.
  BRF_REQUIRE_OK(fixture.coordinator->explain_conflicts(request, before.value().conflicts.entries.front().id));
  Result<AdmissionReport> after = fixture.coordinator->explain_conflicts(request, {});
  BRF_REQUIRE_OK(after);
  BRF_CHECK(after.value().conflicts.entries == before.value().conflicts.entries);
  fixture.reopen();
  Result<AdmissionReport> restarted = fixture.coordinator->explain_conflicts(request, {});
  BRF_REQUIRE_OK(restarted);
  BRF_CHECK(restarted.value().conflicts.entries == before.value().conflicts.entries);
}

// --- idempotency ------------------------------------------------------------
BRF_TEST(contract_admission, retried_create_replays_after_its_interval_opened) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  const ReservationTerms request = terms(claimant_a(), "r1", 10, hours(1, 3));
  Result<CommitResult> first = commit(core, 1, request);
  BRF_REQUIRE(committed(first));
  // The reply was lost and the caller retries after the interval has opened.
  fixture.advance(2 * kHour);
  Result<CommitResult> retried = commit(core, 1, request);
  BRF_REQUIRE_OK(retried);
  BRF_CHECK(retried.value().replayed);
  BRF_CHECK(retried.value().record.id == first.value().record.id);
}

BRF_TEST(contract_admission, retired_commitment_is_still_confirmed) {
  CoordinatorConfig bounds;
  bounds.max_history_records = 1;
  Bounded bounded(bounds);
  BRF_REQUIRE(bounded.coordinator != nullptr);
  ReservationCoordinator& core = *bounded.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, core.incarnation().epoch, "r1", 100 * kGbit));
  const ReservationTerms request = terms(claimant_a(), "r1", 10, hours(1, 2));
  Result<CommitResult> first = commit(core, 1, request);
  BRF_REQUIRE(committed(first));
  BRF_REQUIRE_OK(core.release_reservation(ctx(core, claimant_a(), 2), first.value().record.id,
                                          ReservationGeneration(1)));
  for (std::uint64_t i = 0; i < 3; ++i) {
    Result<CommitResult> next = commit(core, 10 + 2 * i, request);
    BRF_REQUIRE(committed(next));
    BRF_REQUIRE_OK(core.release_reservation(ctx(core, claimant_a(), 11 + 2 * i), next.value().record.id,
                                            ReservationGeneration(1)));
  }
  BRF_REQUIRE(committed(commit(core, 30, request)));
  BRF_REQUIRE(state_of(core, first.value().record.id, 1) == ReservationState::kRetired);
  Result<AttemptReconciliation> answer = core.reconcile_attempt(ctx(core, claimant_a(), 40), attempt_of(1));
  BRF_REQUIRE_OK(answer);
  BRF_CHECK(answer.value().known);
  BRF_CHECK(answer.value().committed);
  Result<CommitResult> retried = commit(core, 1, request);
  BRF_REQUIRE_OK(retried);
  BRF_CHECK(retried.value().replayed);
  BRF_CHECK(retried.value().record.id == first.value().record.id);
}

BRF_TEST(contract_admission, failed_compaction_does_not_deny_a_commitment) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  // A directory in the place of the snapshot file makes every compaction fail.
  const std::filesystem::path blocked = fixture.directory_.path() / "fabric.brfsnap";
  std::error_code ec;
  std::filesystem::create_directories(blocked / "in-the-way", ec);
  BRF_REQUIRE(!ec);
  // Bulky authority statements let the journal grow past the compaction threshold.
  std::vector<ResourceCapacity> bulk;
  for (std::uint64_t i = 0; i < 100; ++i) {
    ResourceCapacity capacity = capacity_of(("bulk-" + std::to_string(i)).c_str(), kGbit, 1);
    for (std::size_t j = 0; j < kMaxMaintenanceWindowsPerResource; ++j) {
      MaintenanceWindow works;
      works.interval = hours(1000 + static_cast<std::int64_t>(j), 1001 + static_cast<std::int64_t>(j));
      works.reason = std::string(256, 'x');
      capacity.maintenance.push_back(works);
    }
    bulk.push_back(capacity);
  }
  const std::uint64_t threshold = Store::Options{}.compact_threshold_bytes;
  for (std::uint64_t generation = 2; fixture.coordinator->stats().journal_bytes < threshold; ++generation) {
    BRF_REQUIRE(generation < 20);
    for (ResourceCapacity& capacity : bulk) capacity.generation = ResourceGeneration(generation);
    CapacitySnapshot snapshot = snapshot_of(bulk, generation, fixture.epoch());
    snapshot.complete = false;
    BRF_REQUIRE_OK(fixture.coordinator->ingest_capacity(snapshot, {}, authority(*fixture.coordinator)));
  }
  BRF_REQUIRE(!fixture.coordinator->compact());

  Result<CommitResult> first = commit(*fixture.coordinator, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  BRF_REQUIRE_OK(first);
  BRF_CHECK(first.value().report.outcome == AdmissionOutcome::kCommittable);
  Result<AmendmentResult> second = amend(*fixture.coordinator, 2, first.value().record,
                                         terms(claimant_a(), "r1", 30, hours(1, 2)));
  BRF_REQUIRE_OK(second);
  BRF_CHECK_EQ(second.value().successor.generation.value(), std::uint64_t{2});

  // The next commit after the obstacle is gone compacts, and nothing was lost.
  BRF_CHECK_EQ(fixture.coordinator->stats().snapshot_sequence, std::uint64_t{0});
  std::filesystem::remove_all(blocked, ec);
  BRF_REQUIRE(!ec);
  BRF_REQUIRE(committed(commit(*fixture.coordinator, 3, terms(claimant_b(), "r1", 20, hours(1, 2)))));
  BRF_CHECK(fixture.coordinator->stats().snapshot_sequence > 0);
  fixture.reopen();
  BRF_CHECK_EQ(remaining(*fixture.coordinator, "r1", hours(1, 2)), std::int64_t{50});
  check_audit(*fixture.coordinator);
}

BRF_TEST(contract_admission, refused_amendment_replays_without_a_successor) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  BRF_REQUIRE(committed(first));
  const ReservationTerms oversized = terms(claimant_a(), "r1", 200, hours(1, 2));
  Result<AmendmentResult> refused = amend(core, 2, first.value().record, oversized);
  BRF_REQUIRE_OK(refused);
  BRF_REQUIRE(refused.value().report.outcome == AdmissionOutcome::kInsufficientCapacity);
  Result<AmendmentResult> replayed = amend(core, 2, first.value().record, oversized);
  BRF_REQUIRE_OK(replayed);
  BRF_CHECK(replayed.value().replayed);
  BRF_CHECK(replayed.value().report.outcome == AdmissionOutcome::kInsufficientCapacity);
  BRF_CHECK_EQ(replayed.value().successor.generation.value(), std::uint64_t{0});
}

BRF_TEST(contract_admission, dry_run_registers_no_claimant_generation) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE(committed(commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)))));
  const std::uint64_t records = core.stats().durable_records;
  ReservationTerms newer = terms(claimant_a(), "r1", 10, hours(1, 2));
  newer.claimant_generation = ClaimantGeneration(7);
  BRF_REQUIRE(committed(commit(core, 2, newer, /*dry_run=*/true)));
  BRF_CHECK_EQ(core.stats().durable_records, records);
  BRF_CHECK(committed(commit(core, 3, terms(claimant_a(), "r1", 10, hours(1, 2)))));
}

BRF_TEST(contract_admission, fenced_claimant_is_refused_by_its_terms) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(core.fence(authority(core), claimant_a(), ClaimantGeneration(1), {}, {}, true));
  codec::RequestContext anonymous = ctx(core, claimant_a(), 1);
  anonymous.claimant = ClaimantId{};
  Result<CommitResult> refused =
      core.create_reservation(anonymous, terms(claimant_a(), "r1", 10, hours(1, 2)), {}, false, {});
  BRF_REQUIRE(!refused);
  BRF_CHECK_EQ(refused.error().code, ErrorCode::kFencedClaimant);
}

// --- preemption -------------------------------------------------------------
BRF_TEST(contract_admission, preemption_spares_reservations_that_do_not_compete) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(core.ingest_policy(preempting_policy(4), authority(core)));
  BRF_REQUIRE_OK(core.ingest_capacity(
      snapshot_of({capacity_of("r1", 100 * kGbit, 1), capacity_of("r2", 10 * kGbit, 1)}, 1, fixture.epoch()),
      {}, authority(core)));
  const GuaranteeClass weak = GuaranteeClass::kScavenger;
  // Room is left on r1, and in the first hour of r2.
  Result<CommitResult> elsewhere = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 3), "preempting", weak));
  Result<CommitResult> early = commit(core, 2, terms(claimant_a(), "r2", 5, hours(1, 2), "preempting", weak));
  Result<CommitResult> late = commit(core, 3, terms(claimant_a(), "r2", 10, hours(2, 3), "preempting", weak));
  BRF_REQUIRE(committed(elsewhere));
  BRF_REQUIRE(committed(early));
  BRF_REQUIRE(committed(late));
  ReservationTerms request = terms(claimant_b(), "r1", 5, hours(1, 3), "preempting");
  request.resources.push_back(name_of("r2"));
  Result<CommitResult> winner = commit(core, 4, request);
  BRF_REQUIRE(committed(winner));
  BRF_CHECK_EQ(winner.value().report.preemption_plan.size(), std::size_t{1});
  BRF_CHECK(state_of(core, elsewhere.value().record.id) == ReservationState::kCommitted);
  BRF_CHECK(state_of(core, early.value().record.id) == ReservationState::kCommitted);
  BRF_CHECK(state_of(core, late.value().record.id) == ReservationState::kRevoked);
  check_audit(core);
}

BRF_TEST(contract_admission, preemption_covers_every_member_of_a_series) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(core.ingest_policy(preempting_policy(2), authority(core)));
  const GuaranteeClass weak = GuaranteeClass::kScavenger;
  Result<CommitResult> first = commit(core, 1, terms(claimant_b(), "r1", 80, hours(1, 2), "preempting", weak));
  Result<CommitResult> second = commit(core, 2, terms(claimant_b(), "r1", 80, hours(2, 3), "preempting", weak));
  BRF_REQUIRE(committed(first));
  BRF_REQUIRE(committed(second));
  ReservationTerms request = series_terms(50, 2);
  request.policy = policy_of("preempting");
  Result<CommitResult> winner = commit(core, 3, request);
  BRF_REQUIRE_OK(winner);
  BRF_CHECK(winner.value().report.outcome == AdmissionOutcome::kCommittable);
  BRF_CHECK_EQ(winner.value().members.size(), std::size_t{2});
  BRF_CHECK(state_of(core, second.value().record.id) == ReservationState::kRevoked);
  Result<ReservationRecord> victim = core.get_reservation(first.value().record.id, ReservationGeneration(1));
  BRF_REQUIRE_OK(victim);
  BRF_CHECK(victim.value().state == ReservationState::kRevoked);
  BRF_CHECK(victim.value().state_reason.find(winner.value().record.id.to_hex()) != std::string::npos);
  check_audit(core);
}

BRF_TEST(contract_admission, protected_reservation_is_displaced_only_under_its_own_policy) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(core.ingest_policy(preempting_policy(4), authority(core)));
  PolicyRecord locked = permissive_policy("locked");
  locked.allow_recall_protected = false;
  BRF_REQUIRE_OK(core.ingest_policy(locked, authority(core)));
  Result<CommitResult> shielded =
      commit(core, 1, terms(claimant_a(), "r1", 80, hours(1, 2), "locked", GuaranteeClass::kProtected));
  BRF_REQUIRE(committed(shielded));
  Result<CommitResult> refused = commit(core, 2, terms(claimant_b(), "r1", 50, hours(1, 2), "preempting"));
  BRF_REQUIRE_OK(refused);
  BRF_CHECK(refused.value().report.outcome == AdmissionOutcome::kInsufficientCapacity);
  BRF_CHECK(state_of(core, shielded.value().record.id) == ReservationState::kCommitted);
  check_audit(core);
}

BRF_TEST(contract_admission, amendment_displaces_weaker_reservations) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(fixture.coordinator->ingest_policy(preempting_policy(1), authority(*fixture.coordinator)));
  Result<CommitResult> own =
      commit(*fixture.coordinator, 1, terms(claimant_a(), "r1", 20, hours(1, 2), "preempting"));
  Result<CommitResult> weak = commit(*fixture.coordinator, 2,
                                     terms(claimant_b(), "r1", 80, hours(1, 2), "preempting",
                                           GuaranteeClass::kScavenger));
  BRF_REQUIRE(committed(own));
  BRF_REQUIRE(committed(weak));
  Result<AmendmentResult> grown = amend(*fixture.coordinator, 3, own.value().record,
                                        terms(claimant_a(), "r1", 60, hours(1, 2), "preempting"));
  BRF_REQUIRE_OK(grown);
  BRF_CHECK(grown.value().report.outcome == AdmissionOutcome::kCommittable);
  BRF_CHECK(grown.value().report.preemption_planned);
  BRF_CHECK(state_of(*fixture.coordinator, weak.value().record.id) == ReservationState::kRevoked);
  BRF_CHECK_EQ(remaining(*fixture.coordinator, "r1", hours(1, 2)), std::int64_t{40});
  check_audit(*fixture.coordinator);
  fixture.reopen();
  BRF_CHECK(state_of(*fixture.coordinator, weak.value().record.id) == ReservationState::kRevoked);
  BRF_CHECK_EQ(remaining(*fixture.coordinator, "r1", hours(1, 2)), std::int64_t{40});
  check_audit(*fixture.coordinator);
}

// --- amendment --------------------------------------------------------------
BRF_TEST(contract_admission, amendment_obeys_the_policy_bounds) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  PolicyRecord policy = permissive_policy("strict");
  policy.minimum_reservation_amount = Bandwidth{5 * kGbit};
  policy.max_extra_headroom = Bandwidth{10 * kGbit};
  policy.max_future_horizon = Duration{24 * kHour};
  BRF_REQUIRE_OK(core.ingest_policy(policy, authority(core)));
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(2, 4), "strict"));
  BRF_REQUIRE(committed(first));
  fixture.advance(kHour);

  const ReservationTerms small = terms(claimant_a(), "r1", 1, hours(2, 4), "strict");
  ReservationTerms padded = terms(claimant_a(), "r1", 10, hours(2, 4), "strict");
  padded.headroom_requirement = Bandwidth{20 * kGbit};
  const ReservationTerms distant = terms(claimant_a(), "r1", 10, hours(200, 201), "strict");
  const ReservationTerms past = terms(claimant_a(), "r1", 10, hours(0, 4), "strict");
  std::uint64_t attempt = 2;
  for (const ReservationTerms& refused : {small, padded, distant, past}) {
    Result<AmendmentResult> result = amend(core, attempt++, first.value().record, refused);
    BRF_CHECK(!result);
    if (!result) BRF_CHECK_EQ(result.error().code, ErrorCode::kPolicyRejected);
  }
  // An interval that is already open keeps its start.
  fixture.advance(2 * kHour);
  Result<AmendmentResult> kept =
      amend(core, attempt, first.value().record, terms(claimant_a(), "r1", 20, hours(2, 4), "strict"));
  BRF_REQUIRE_OK(kept);
  BRF_CHECK(kept.value().successor.state == ReservationState::kActive);
}

BRF_TEST(contract_admission, amendment_requires_the_owning_claimant) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  BRF_REQUIRE(committed(first));
  Result<AmendmentResult> foreign =
      core.amend_reservation(ctx(core, claimant_b(), 2), first.value().record.id, ReservationGeneration(1),
                             terms(claimant_a(), "r1", 1, hours(1, 2)), false);
  BRF_REQUIRE(!foreign);
  BRF_CHECK_EQ(foreign.error().code, ErrorCode::kAuthorityRequired);
  BRF_CHECK_EQ(remaining(core, "r1", hours(1, 2)), std::int64_t{90});
}

BRF_TEST(contract_admission, ended_reservation_is_not_revived_by_an_amendment) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> elapsed = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  Result<CommitResult> recalled = commit(
      core, 2, terms(claimant_a(), "r1", 10, hours(1, 9), "fabric-default", GuaranteeClass::kScavenger));
  BRF_REQUIRE(committed(elapsed));
  BRF_REQUIRE(committed(recalled));
  BRF_REQUIRE_OK(core.recall_reservation(ctx(core, claimant_b(), 3), recalled.value().record.id,
                                         ReservationGeneration(1), Timestamp{kBaseEpochNs + 2 * kHour},
                                         Duration{0}, false));
  // Nothing has reconciled the time that passed when the amendments arrive.
  fixture.advance(3 * kHour);
  Result<AmendmentResult> first =
      amend(core, 4, elapsed.value().record, terms(claimant_a(), "r1", 10, hours(4, 5)));
  BRF_CHECK(!first);
  if (!first) BRF_CHECK_EQ(first.error().code, ErrorCode::kIllegalTransition);
  Result<AmendmentResult> second =
      amend(core, 5, recalled.value().record, terms(claimant_a(), "r1", 10, hours(4, 9)));
  BRF_CHECK(!second);
  BRF_CHECK(state_of(core, elapsed.value().record.id) == ReservationState::kExpired);
  BRF_CHECK(state_of(core, recalled.value().record.id) == ReservationState::kRevoked);
  check_audit(core);
}

BRF_TEST(contract_admission, single_reservation_is_not_amended_into_a_series) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  const Interval window = series_terms(10, 3).interval;
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, window));
  BRF_REQUIRE(committed(first));
  // Reporting success here would leave two of the three members uncommitted.
  Result<AmendmentResult> refused = amend(core, 2, first.value().record, series_terms(10, 3));
  BRF_CHECK(!refused);
  BRF_CHECK(state_of(core, first.value().record.id) == ReservationState::kCommitted);
}

BRF_TEST(contract_admission, later_member_amended_to_a_shorter_series) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> series = commit(*fixture.coordinator, 1, series_terms(20, 3));
  BRF_REQUIRE(committed(series));
  const std::vector<ReservationRecord> old = series.value().members;
  Result<AmendmentResult> shortened = amend(*fixture.coordinator, 2, old[2], series_terms(30, 1));
  BRF_REQUIRE_OK(shortened);
  BRF_REQUIRE(shortened.value().members.size() == 1);
  BRF_CHECK(shortened.value().successor.id == old[0].id);
  BRF_CHECK_EQ(shortened.value().successor.generation.value(), std::uint64_t{2});
  for (int pass = 0; pass < 2; ++pass) {
    BRF_CHECK(state_of(*fixture.coordinator, old[0].id, 1) == ReservationState::kSuperseded);
    BRF_CHECK(state_of(*fixture.coordinator, old[1].id) == ReservationState::kSuperseded);
    BRF_CHECK(state_of(*fixture.coordinator, old[2].id) == ReservationState::kSuperseded);
    BRF_CHECK_EQ(remaining(*fixture.coordinator, "r1", hours(1, 2)), std::int64_t{70});
    BRF_CHECK_EQ(remaining(*fixture.coordinator, "r1", hours(2, 4)), std::int64_t{100});
    check_audit(*fixture.coordinator);
    fixture.reopen();
  }
}

BRF_TEST(contract_admission, series_amendment_leaves_an_ended_member_alone) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> series = commit(*fixture.coordinator, 1, series_terms(20, 3));
  BRF_REQUIRE(committed(series));
  const std::vector<ReservationRecord> old = series.value().members;
  fixture.advance(100 * kMinute);  // The first member has ended, the second has not begun.
  Result<AmendmentResult> amended = amend(*fixture.coordinator, 2, old[1], series_terms(30, 3));
  BRF_REQUIRE_OK(amended);
  BRF_CHECK_EQ(amended.value().members.size(), std::size_t{2});
  for (int pass = 0; pass < 2; ++pass) {
    BRF_CHECK(state_of(*fixture.coordinator, old[0].id) == ReservationState::kExpired);
    for (std::size_t i = 1; i < 3; ++i) {
      Result<ReservationRecord> member =
          fixture.coordinator->get_reservation(old[i].id, ReservationGeneration(0));
      BRF_REQUIRE_OK(member);
      BRF_CHECK_EQ(member.value().generation.value(), std::uint64_t{2});
      BRF_CHECK_EQ(member.value().authority.reservation_generation.value(), std::uint64_t{2});
      BRF_CHECK(member.value().terms.interval == old[i].terms.interval);
      BRF_CHECK(state_of(*fixture.coordinator, old[i].id, 1) == ReservationState::kSuperseded);
    }
    check_audit(*fixture.coordinator);
    fixture.reopen();
  }
}

BRF_TEST(contract_admission, regrown_series_never_reuses_a_generation) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> series = commit(core, 1, series_terms(20, 3));
  BRF_REQUIRE(committed(series));
  const std::vector<ReservationRecord> old = series.value().members;
  Result<AmendmentResult> shortened = amend(core, 2, old[0], series_terms(20, 1));
  BRF_REQUIRE_OK(shortened);
  Result<AmendmentResult> regrown = amend(core, 3, shortened.value().successor, series_terms(30, 3));
  BRF_REQUIRE_OK(regrown);
  BRF_REQUIRE(regrown.value().members.size() == 3);
  BRF_CHECK_EQ(regrown.value().members[0].generation.value(), std::uint64_t{3});
  BRF_CHECK_EQ(regrown.value().members[2].generation.value(), std::uint64_t{2});
  BRF_CHECK_EQ(regrown.value().members[2].authority.reservation_generation.value(), std::uint64_t{2});
  // The first generation is history that must stay what it was.
  Result<ReservationRecord> history = core.get_reservation(old[2].id, ReservationGeneration(1));
  BRF_REQUIRE_OK(history);
  BRF_CHECK(history.value().state == ReservationState::kSuperseded);
  BRF_CHECK_EQ(history.value().terms.amount.bps, 20 * kGbit);
  check_audit(core);
}

BRF_TEST(contract_admission, second_amendment_is_no_lineage_cycle) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  BRF_REQUIRE(committed(first));
  Result<AmendmentResult> second =
      amend(core, 2, first.value().record, terms(claimant_a(), "r1", 20, hours(1, 2)));
  BRF_REQUIRE_OK(second);
  BRF_REQUIRE_OK(amend(core, 3, second.value().successor, terms(claimant_a(), "r1", 30, hours(1, 2))));
  check_audit(core);
}

// --- bounds on a series -----------------------------------------------------
BRF_TEST(contract_admission, every_series_member_counts_against_the_bounds) {
  CoordinatorConfig bounds;
  bounds.max_live_reservations = 2;
  Bounded bounded(bounds);
  BRF_REQUIRE(bounded.coordinator != nullptr);
  ReservationCoordinator& core = *bounded.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, core.incarnation().epoch, "r1", 100 * kGbit));
  Result<CommitResult> refused = commit(core, 1, series_terms(10, 3));
  BRF_REQUIRE(!refused);
  BRF_CHECK_EQ(refused.error().code, ErrorCode::kResourceExhausted);
  BRF_CHECK(committed(commit(core, 2, series_terms(10, 2))));
}

BRF_TEST(contract_admission, last_series_member_stays_inside_the_horizon) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  PolicyRecord policy = permissive_policy("short-term");
  policy.max_future_horizon = Duration{2 * kHour};
  BRF_REQUIRE_OK(core.ingest_policy(policy, authority(core)));
  ReservationTerms request = series_terms(10, 3);  // Starts at 1 h, 2 h and 3 h.
  request.policy = policy_of("short-term");
  Result<CommitResult> refused = commit(core, 1, request);
  BRF_REQUIRE(!refused);
  BRF_CHECK_EQ(refused.error().code, ErrorCode::kPolicyRejected);
  request.recurrence.count = 2;
  BRF_CHECK(committed(commit(core, 2, request)));
}

// --- overcommit -------------------------------------------------------------
BRF_TEST(contract_admission, permitted_overcommit_is_recorded) {
  Fixture fixture;
  BRF_REQUIRE_OK(seed_authority(*fixture.coordinator, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(fixture.coordinator->ingest_policy(overcommitting_policy(20), authority(*fixture.coordinator)));
  Result<CommitResult> first =
      commit(*fixture.coordinator, 1, terms(claimant_a(), "r1", 100, hours(1, 2), "overcommitting"));
  BRF_REQUIRE(committed(first));
  BRF_CHECK(!emergency_active(*fixture.coordinator));
  Result<CommitResult> over = commit(*fixture.coordinator, 2,
                                     terms(claimant_b(), "r1", 15, hours(1, 2), "overcommitting",
                                           GuaranteeClass::kScavenger));
  BRF_REQUIRE(committed(over));
  BRF_CHECK(emergency_active(*fixture.coordinator));
  check_audit(*fixture.coordinator);
  // Other policies cannot add to it.
  Result<CommitResult> refused = commit(*fixture.coordinator, 3, terms(claimant_b(), "r1", 1, hours(5, 6)));
  BRF_REQUIRE_OK(refused);
  BRF_CHECK(refused.value().report.outcome == AdmissionOutcome::kEmergencyOvercommit);

  // Acknowledged: the commitments stay, and the audit accepts exactly them.
  BRF_REQUIRE_OK(fixture.coordinator->resolve_overcommit(
      authority(*fixture.coordinator), name_of("r1"), ReservationCoordinator::OvercommitResolution::kRetain));
  check_audit(*fixture.coordinator);
  fixture.reopen();
  check_audit(*fixture.coordinator);

  // More overcommitment is a new event; revoking ends with a closed resource.
  BRF_REQUIRE(committed(commit(*fixture.coordinator, 4,
                               terms(claimant_b(), "r1", 5, hours(1, 2), "overcommitting",
                                     GuaranteeClass::kScavenger))));
  BRF_CHECK(emergency_active(*fixture.coordinator));
  BRF_REQUIRE_OK(fixture.coordinator->resolve_overcommit(
      authority(*fixture.coordinator), name_of("r1"), ReservationCoordinator::OvercommitResolution::kRevoke));
  BRF_CHECK(state_of(*fixture.coordinator, first.value().record.id) == ReservationState::kCommitted);
  BRF_CHECK(state_of(*fixture.coordinator, over.value().record.id) == ReservationState::kRevoked);
  BRF_CHECK(!emergency_active(*fixture.coordinator));
  check_audit(*fixture.coordinator);
}

BRF_TEST(contract_admission, hold_above_the_ceiling_is_recorded) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  BRF_REQUIRE_OK(core.ingest_policy(overcommitting_policy(20), authority(core)));
  BRF_REQUIRE(committed(commit(core, 1, terms(claimant_a(), "r1", 100, hours(1, 2), "overcommitting"))));
  BRF_REQUIRE_OK(core.acquire_hold(ctx(core, claimant_b(), 2),
                                   terms(claimant_b(), "r1", 10, hours(1, 2), "overcommitting"),
                                   Timestamp{kBaseEpochNs + kSecond}));
  BRF_CHECK(emergency_active(core));
  check_audit(core);
}

BRF_TEST(contract_admission, resolution_counts_every_obligation) {
  CoordinatorConfig bounds;
  bounds.index_scan_limit = 1;
  Bounded bounded(bounds);
  BRF_REQUIRE(bounded.coordinator != nullptr);
  ReservationCoordinator& core = *bounded.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, core.incarnation().epoch, "r1", 100 * kGbit));
  BRF_REQUIRE_OK(core.ingest_policy(overcommitting_policy(100), authority(core)));
  for (std::uint64_t i = 0; i < 4; ++i) {
    BRF_REQUIRE(committed(commit(core, 1 + i, terms(claimant_a(), "r1", 40, hours(1, 2), "overcommitting"))));
  }
  BRF_REQUIRE_OK(core.resolve_overcommit(authority(core), name_of("r1"),
                                         ReservationCoordinator::OvercommitResolution::kRevoke));
  BRF_CHECK_EQ(remaining(core, "r1", hours(1, 2)), std::int64_t{20});
  check_audit(core);
}

BRF_TEST(contract_admission, resolution_never_revokes_an_elapsed_commitment) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  Result<CommitResult> served = commit(core, 1, terms(claimant_a(), "r1", 40, hours(1, 2)));
  Result<CommitResult> future = commit(core, 2, terms(claimant_a(), "r1", 40, hours(5, 6)));
  BRF_REQUIRE(committed(served));
  BRF_REQUIRE(committed(future));
  BRF_REQUIRE_OK(core.ingest_capacity(snapshot_of({capacity_of("r2", 100 * kGbit, 1)}, 2, fixture.epoch()),
                                      {name_of("r1")}, authority(core)));
  fixture.advance(3 * kHour);
  BRF_REQUIRE_OK(core.resolve_overcommit(authority(core), name_of("r1"),
                                         ReservationCoordinator::OvercommitResolution::kRevoke));
  BRF_CHECK(state_of(core, served.value().record.id) == ReservationState::kExpired);
  BRF_CHECK(state_of(core, future.value().record.id) == ReservationState::kRevoked);
}

BRF_TEST(contract_admission, partly_rebound_obligations_still_raise_the_emergency) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  PolicyRecord policy = permissive_policy("following");
  policy.auto_revalidate_on_generation_change = true;
  BRF_REQUIRE_OK(core.ingest_policy(policy, authority(core)));
  BRF_REQUIRE(committed(commit(core, 1, terms(claimant_a(), "r1", 50, hours(1, 2), "following"))));
  BRF_REQUIRE(committed(commit(core, 2, terms(claimant_b(), "r1", 50, hours(1, 2), "following"))));
  // One of the two moves onto the smaller generation, the other cannot follow:
  // together they still exceed what the authority offers.
  BRF_REQUIRE_OK(core.ingest_capacity(snapshot_of({capacity_of("r1", 80 * kGbit, 2)}, 2, fixture.epoch()), {},
                                      authority(core)));
  BRF_CHECK_EQ(remaining(core, "r1", hours(1, 2)), std::int64_t{30});
  BRF_CHECK(emergency_active(core));
  check_audit(core);
}

// --- capacity, path and policy authority -------------------------------------
BRF_TEST(contract_admission, complete_snapshot_withdraws_missing_resources) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(core.ingest_policy(permissive_policy("fabric-default"), authority(core)));
  BRF_REQUIRE_OK(core.ingest_capacity(
      snapshot_of({capacity_of("r1", 100 * kGbit, 1), capacity_of("r2", 100 * kGbit, 1)}, 1, fixture.epoch()),
      {}, authority(core)));
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2)));
  BRF_REQUIRE(committed(first));
  // A partial statement says nothing about the resources it leaves out.
  CapacitySnapshot partial = snapshot_of({capacity_of("r2", 90 * kGbit, 2)}, 2, fixture.epoch());
  partial.complete = false;
  BRF_REQUIRE_OK(core.ingest_capacity(partial, {}, authority(core)));
  BRF_CHECK(committed(commit(core, 2, terms(claimant_a(), "r1", 10, hours(1, 2)))));
  // A complete one withdraws them.
  BRF_REQUIRE_OK(core.ingest_capacity(snapshot_of({capacity_of("r2", 80 * kGbit, 3)}, 3, fixture.epoch()), {},
                                      authority(core)));
  BRF_CHECK(!committed(commit(core, 3, terms(claimant_a(), "r1", 10, hours(1, 2)))));
  Result<ReservationRecord> bound = core.get_reservation(first.value().record.id, ReservationGeneration(1));
  BRF_REQUIRE_OK(bound);
  BRF_CHECK(bound.value().applicability_reason == ApplicabilityReason::kResourceWithdrawn);
  BRF_CHECK(emergency_active(core));
  check_audit(core);
}

BRF_TEST(contract_admission, retired_path_invalidates_a_binding_of_generation_zero) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  PathAuthoritySnapshot paths;
  paths.id = Identity128::from_hex("00ff00ff00ff00ff00ff00ff00ff00ff").value();
  paths.generation = CapacitySnapshotGeneration(1);
  paths.fabric_epoch = fixture.epoch();
  PathAuthority path;
  path.path = path_of("path-a");
  path.components = {name_of("r1")};
  paths.paths = {path};
  BRF_REQUIRE_OK(core.ingest_paths(paths, authority(core)));
  ReservationTerms request = terms(claimant_a(), "r1", 10, hours(1, 2));
  request.binding_kind = BindingKind::kPath;
  request.resources.clear();
  request.path = path_of("path-a");
  Result<CommitResult> first = commit(core, 1, request);
  BRF_REQUIRE(committed(first));
  paths.paths.front().generation = PathAuthorityGeneration(1);
  paths.paths.front().retired = true;
  paths.generation = CapacitySnapshotGeneration(2);
  BRF_REQUIRE_OK(core.ingest_paths(paths, authority(core)));
  Result<ReservationRecord> bound = core.get_reservation(first.value().record.id, ReservationGeneration(1));
  BRF_REQUIRE_OK(bound);
  BRF_CHECK(bound.value().applicability == Applicability::kRevalidationRequired);
}

BRF_TEST(contract_admission, first_registration_of_a_policy_requires_revalidation) {
  Fixture fixture;
  ReservationCoordinator& core = *fixture.coordinator;
  BRF_REQUIRE_OK(seed_authority(core, fixture.epoch(), "r1", 100 * kGbit));
  // Committed under the strict built-in policy, because "gold" is not registered.
  Result<CommitResult> first = commit(core, 1, terms(claimant_a(), "r1", 10, hours(1, 2), "gold"));
  BRF_REQUIRE(committed(first));
  PolicyRecord gold = permissive_policy("gold");
  gold.allow_recall_guaranteed = true;
  BRF_REQUIRE_OK(core.ingest_policy(gold, authority(core)));
  Result<ReservationRecord> bound = core.get_reservation(first.value().record.id, ReservationGeneration(1));
  BRF_REQUIRE_OK(bound);
  BRF_CHECK(bound.value().applicability == Applicability::kRevalidationRequired);
  BRF_CHECK(bound.value().applicability_reason == ApplicabilityReason::kPolicyMaterialChange);
}

// --- index ------------------------------------------------------------------
namespace {

[[nodiscard]] IndexEntry entry_of(std::uint64_t id, std::int64_t start, std::int64_t end) {
  IndexEntry entry;
  entry.id = Identity128::derive(claimant_a(), id);
  entry.holder_generation = 1;
  entry.resource = name_of("r1");
  entry.interval = window_of(start, end);
  entry.amount = Bandwidth{10};
  return entry;
}

}  // namespace

BRF_TEST(contract_admission, overlap_count_is_true_beyond_the_scan_limit) {
  CapacityIndex index;
  for (std::uint64_t i = 0; i < 10; ++i) {
    BRF_REQUIRE_OK(index.insert(entry_of(i, 100, 200)));
  }
  std::size_t total = 0;
  bool truncated = false;
  const std::vector<IndexEntry> overlaps =
      index.overlapping(name_of("r1"), window_of(0, 1000), 100, 4, &total, &truncated);
  BRF_CHECK_EQ(overlaps.size(), std::size_t{4});
  BRF_CHECK_EQ(total, std::size_t{10});
  BRF_CHECK(truncated);
}

BRF_TEST(contract_admission, bounded_timeline_is_the_exact_beginning) {
  CapacityIndex index;
  for (std::uint64_t i = 0; i < 40; ++i) {
    BRF_REQUIRE_OK(index.insert(entry_of(i, 100, 1000 + static_cast<std::int64_t>(i))));
  }
  BRF_REQUIRE_OK(index.insert(entry_of(100, 500, 600)));
  bool truncated = false;
  const std::vector<ChangePoint> points = index.timeline(name_of("r1"), window_of(0, 5000), 4, &truncated);
  BRF_CHECK(truncated);
  BRF_REQUIRE(points.size() == 4);
  BRF_CHECK_EQ(points[0].at.ns, std::int64_t{0});
  BRF_CHECK_EQ(points[1].at.ns, std::int64_t{100});
  BRF_CHECK_EQ(points[2].at.ns, std::int64_t{500});
  BRF_CHECK_EQ(points[2].committed.bps, std::int64_t{410});
  BRF_CHECK_EQ(points[3].at.ns, std::int64_t{600});
  // The whole function fits: nothing is cut and nothing is reported as cut.
  const std::vector<ChangePoint> whole = index.timeline(name_of("r1"), window_of(0, 1000), 4, &truncated);
  BRF_CHECK_EQ(whole.size(), std::size_t{4});
  BRF_CHECK(!truncated);
}

// --- values -----------------------------------------------------------------
BRF_TEST(contract_admission, scaled_bandwidth_never_wraps) {
  // 18446745 T is 926 Gbit/s modulo 2^64.
  BRF_CHECK(!parse_bandwidth("18446745T"));
  BRF_CHECK(!parse_bandwidth("1001T"));
  BRF_REQUIRE_OK(parse_bandwidth("1000T"));
  BRF_CHECK_EQ(parse_bandwidth("1000T").value().bps, kMaxBandwidthBps);
}

BRF_TEST(contract_admission, timestamps_outside_the_timeline_are_refused) {
  // 584 years and a half after an instant, its nanoseconds repeat modulo 2^64.
  BRF_CHECK(!parse_timestamp("2560-01-01T00:00:00Z"));
  BRF_CHECK(!parse_timestamp("9999-12-31T23:59:59Z"));
  BRF_CHECK(!parse_timestamp("2100-01-01T00:00:00.000000001Z"));
  BRF_REQUIRE_OK(parse_timestamp("2100-01-01T00:00:00.000000000Z"));
  // Shortened precision is a second spelling of the same instant.
  BRF_CHECK(!parse_timestamp("2026-01-01T00:00:00.5Z"));
}
