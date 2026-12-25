// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <string>
#include <vector>

#include "coordinator_impl.hpp"

namespace brf {
namespace {

/// Bounds the durable work of one resolution call.
constexpr std::size_t kMaxRevocationsPerCall = 4096;

}  // namespace

Status ReservationCoordinator::resolve_overcommit(const codec::RequestContext& context,
                                                  const ResourceName& resource,
                                                  OvercommitResolution resolution) {
  std::lock_guard<std::mutex> guard(impl_->mutex);
  const Timestamp now = impl_->now_locked();
  Status valid = impl_->validate_context_locked(context, /*require_attempt=*/true);
  if (!valid) return valid;
  // An elapsed commitment is no longer an obligation: it expires, it is never
  // revoked to make room.
  Status reconciled = impl_->reconcile_locked(now);
  if (!reconciled) return reconciled;
  auto entry = impl_->overcommit.find(resource);
  if (entry == impl_->overcommit.end() || entry->second.resolved) {
    return make_error(ErrorCode::kNotFound, "resource '" + resource.str() +
                                                "' has no unresolved overcommit state");
  }
  const CapacityLedger::Entry* ledger_entry = impl_->ledger.find(resource);
  if (ledger_entry == nullptr) {
    return make_error(ErrorCode::kNotFound, "resource '" + resource.str() + "' is not known");
  }
  if (resolution == OvercommitResolution::kRevoke) {
    const Bandwidth ceiling =
        ledger_entry->withdrawn ? Bandwidth{0} : ledger_entry->capacity.committable_ceiling();
    const Interval horizon{Timestamp{0}, Timestamp{kMaxTimestampNs}};
    // Outstanding obligations may be indexed (live generation) or unindexed (a
    // generation that is no longer live). Both count and both are eligible
    // victims, so they are taken from the records and never from a bounded scan.
    std::vector<ReservationRecord*> obligations;
    IntervalCapacityIndex outstanding;
    for (auto& pair : impl_->records) {
      ReservationRecord& record = pair.second;
      if (!record.consumes()) continue;
      const bool bound = std::any_of(record.authority.resources.begin(), record.authority.resources.end(),
                                     [&](const ResourceRef& ref) { return ref.resource == resource; });
      const Interval window = record.consuming_interval();
      if (!bound || window.empty()) continue;
      obligations.push_back(&record);
      outstanding.add(window, record.terms.amount);
    }
    std::sort(obligations.begin(), obligations.end(),
              [](const ReservationRecord* a, const ReservationRecord* b) {
                if (a->terms.guarantee != b->terms.guarantee) return a->terms.guarantee < b->terms.guarantee;
                if (!(a->id == b->id)) return a->id < b->id;
                return a->generation < b->generation;
              });
    codec::RequestContext revoke_context = context;
    revoke_context.reason = "overcommit resolution on " + resource.str();
    std::size_t revoked = 0;
    for (ReservationRecord* victim : obligations) {
      if (!(ceiling < outstanding.peak(horizon))) break;
      if (revoked >= kMaxRevocationsPerCall) {
        // The work per call is bounded; the state stays unresolved until the
        // resource really closes.
        return make_error(ErrorCode::kResourceExhausted,
                          "resource '" + resource.str() +
                              "' does not close yet; repeat the resolution to continue");
      }
      const Interval window = victim->consuming_interval();
      Status transitioned = impl_->transition_locked(*victim, ReservationState::kRevoked, now,
                                                     revoke_context.reason, revoke_context, Timestamp{},
                                                     nullptr);
      if (!transitioned) return transitioned;
      outstanding.remove(window, victim->terms.amount);
      ++impl_->stats.revocations;
      ++revoked;
    }
  }
  codec::DurableRecord durable;
  durable.kind = RecordKind::kOvercommit;
  durable.overcommit.resource = resource;
  durable.overcommit.generation = ledger_entry->capacity.generation;
  durable.overcommit.committed_peak = impl_->index.peak_committed(
      resource, Interval{Timestamp{0}, Timestamp{kMaxTimestampNs}});
  durable.overcommit.ceiling =
      ledger_entry->withdrawn ? Bandwidth{0} : ledger_entry->capacity.committable_ceiling();
  durable.overcommit.window = Interval{Timestamp{0}, Timestamp{kMaxTimestampNs}};
  durable.overcommit.at = now;
  durable.overcommit.resolved = true;
  Result<DurableSequence> appended = impl_->append_locked(durable);
  if (!appended) return appended.error();
  entry->second.resolved = true;
  entry->second.mutation = durable.overcommit;
  return {};
}

}  // namespace brf
