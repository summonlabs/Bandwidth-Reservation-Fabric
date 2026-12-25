// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// brf-coordinator: serves the reservation fabric over real TCP.
//
// Every request is answered from the authoritative core. A durable commit is
// flushed to stable storage before its response frame is written, so a client
// that loses the reply reconciles by attempt identity instead of guessing.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "brf/brf.hpp"

namespace {

using brf::Result;
using brf::Status;

struct ServerOptions {
  std::string store_directory;
  std::uint16_t port = 0;
  std::string port_file;
  std::string epoch_file;
  std::size_t max_connections = 32;
};

[[nodiscard]] brf::protocol::StatusResponse status_of(brf::AdmissionOutcome outcome,
                                                      const std::string& message) {
  brf::protocol::StatusResponse response;
  response.outcome = outcome;
  response.message = message;
  return response;
}

/// The outcome is what a caller branches on, so a refusal names its own one.
[[nodiscard]] brf::AdmissionOutcome outcome_of(brf::ErrorCode code) {
  switch (code) {
    case brf::ErrorCode::kInsufficientCapacity: return brf::AdmissionOutcome::kInsufficientCapacity;
    case brf::ErrorCode::kPolicyRejected: return brf::AdmissionOutcome::kPolicyRejected;
    case brf::ErrorCode::kStaleGeneration: return brf::AdmissionOutcome::kStaleResource;
    case brf::ErrorCode::kInvalidInterval: return brf::AdmissionOutcome::kInvalidInterval;
    case brf::ErrorCode::kFencedClaimant: return brf::AdmissionOutcome::kClaimantFenced;
    case brf::ErrorCode::kUnsupported: return brf::AdmissionOutcome::kUnsupported;
    case brf::ErrorCode::kCapacityOvercommit: return brf::AdmissionOutcome::kEmergencyOvercommit;
    case brf::ErrorCode::kStaleEpoch: return brf::AdmissionOutcome::kStaleEpoch;
    case brf::ErrorCode::kGenerationMismatch: return brf::AdmissionOutcome::kGenerationMismatch;
    case brf::ErrorCode::kResourceExhausted: return brf::AdmissionOutcome::kResourceExhausted;
    case brf::ErrorCode::kConflict: return brf::AdmissionOutcome::kConflict;
    default: return brf::AdmissionOutcome::kInvalidRequest;
  }
}

[[nodiscard]] Status send_error(brf::TcpSocket& socket, brf::ErrorCode code, const std::string& message) {
  brf::protocol::ErrorResponse response;
  response.code = code;
  response.outcome = outcome_of(code);
  response.message = message;
  brf::Writer writer(256);
  brf::protocol::encode(writer, response);
  return socket.write_frame(brf::protocol::MessageType::kError, writer.buffer());
}

template <class Response>
[[nodiscard]] Status send_response(brf::TcpSocket& socket, brf::protocol::MessageType type,
                                   const Response& response) {
  brf::Writer writer(512);
  brf::protocol::encode(writer, response);
  if (writer.size() > brf::protocol::kMaxPayloadBytes) {
    return send_error(socket, brf::ErrorCode::kResourceExhausted,
                      "the answer of " + std::to_string(writer.size()) + " bytes does not fit into one frame");
  }
  return socket.write_frame(type, writer.buffer());
}

/// A list that does not fit into one frame is cut and marked as truncated.
[[nodiscard]] Status send_records(brf::TcpSocket& socket, brf::protocol::ReservationListResponse response) {
  brf::Writer frame(512);
  brf::protocol::ReservationListResponse head;
  head.message = response.message;
  brf::protocol::encode(frame, head);
  std::size_t bytes = frame.size();
  std::size_t kept = 0;
  for (const brf::ReservationRecord& record : response.records) {
    brf::Writer writer(512);
    brf::codec::encode(writer, record);
    if (bytes + writer.size() > brf::protocol::kMaxPayloadBytes) break;
    bytes += writer.size();
    ++kept;
  }
  if (kept < response.records.size()) {
    response.records.resize(kept);
    response.truncated = true;
  }
  return send_response(socket, brf::protocol::MessageType::kOk, response);
}

/// The outcome of a commitment always reaches the caller: a series too large
/// for one frame is answered without the member records, and says so.
template <class Response>
[[nodiscard]] Status send_commitment(brf::TcpSocket& socket, Response response) {
  brf::Writer writer(512);
  brf::protocol::encode(writer, response);
  if (writer.size() > brf::protocol::kMaxPayloadBytes && !response.result.members.empty()) {
    response.result.members.clear();
    response.message =
        "the member records do not fit into one frame and are omitted; the series names every member";
  }
  return send_response(socket, brf::protocol::MessageType::kOk, response);
}

/// Decodes one whole request: bytes after it are refused before it takes effect.
template <class Request>
[[nodiscard]] Status decode_request(const brf::protocol::Frame& frame, Request& request) {
  brf::Reader reader(frame.payload);
  Status decoded = brf::protocol::decode(reader, request);
  if (!decoded) return decoded;
  if (!reader.exhausted()) {
    return brf::make_error(brf::ErrorCode::kCorrupt, "request payload has trailing bytes");
  }
  return {};
}

/// A request without arguments is sent empty or as one zero byte.
[[nodiscard]] bool has_no_arguments(const brf::protocol::Frame& frame) {
  return frame.payload.empty() || (frame.payload.size() == 1 && frame.payload[0] == '\0');
}

class Session {
 public:
  Session(brf::ReservationCoordinator& coordinator, brf::TcpSocket socket)
      : coordinator_(coordinator), socket_(std::move(socket)) {}

  [[nodiscard]] Status serve() {
    for (;;) {
      Result<brf::protocol::Frame> frame = socket_.read_frame(brf::protocol::kMaxFrameBytes);
      if (!frame) {
        // A closed peer, a malformed frame, or a checksum failure all end the
        // session; the durable state is unaffected either way. A peer that is
        // still there hears why it was refused.
        if (frame.code() != brf::ErrorCode::kCancelled && frame.code() != brf::ErrorCode::kIo) {
          refuse(frame.error());
        }
        return {};
      }
      if (frame.value().type == brf::protocol::MessageType::kShutdown && has_no_arguments(frame.value())) {
        shutdown_requested_ = true;
        brf::protocol::StatusResponse response =
            status_of(brf::AdmissionOutcome::kCommittable, "shutdown accepted");
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      Status handled = dispatch(frame.value());
      if (!handled) return handled;
      if (stop_.load()) return {};
    }
  }

  /// Tells the peer why it is not served and ends the connection.
  void refuse(const brf::Error& reason) {
    Status sent = send_error(socket_, reason.code, reason.message);
    if (sent) socket_.finish();
  }

  [[nodiscard]] bool shutdown_requested() const noexcept { return shutdown_requested_; }
  void stop() noexcept { stop_.store(true); }
  void close() noexcept { socket_.close(); }

 private:
  /// Reads are refused like writes when they assert an old epoch or come from a
  /// fenced boot or claimant. Asking for no attempt checks exactly that.
  template <class Request>
  [[nodiscard]] Status decode_query(const brf::protocol::Frame& frame, Request& request) {
    Status decoded = decode_request(frame, request);
    if (!decoded) return decoded;
    Result<brf::AttemptReconciliation> checked =
        coordinator_.reconcile_attempt(request.context, brf::AttemptId{});
    if (!checked) return checked.error();
    return {};
  }

  [[nodiscard]] Status dispatch(const brf::protocol::Frame& frame) {
    switch (frame.type) {
      case brf::protocol::MessageType::kHello: {
        brf::protocol::HelloRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        if (request.protocol_version != brf::kWireProtocolVersion) {
          return send_error(socket_, brf::ErrorCode::kUnsupported,
                            "protocol version " + std::to_string(request.protocol_version) +
                                " is not supported; this coordinator speaks version " +
                                std::to_string(brf::kWireProtocolVersion));
        }
        brf::protocol::HelloResponse response;
        const brf::CoordinatorIncarnation incarnation = coordinator_.incarnation();
        response.epoch = incarnation.epoch;
        response.coordinator_boot = incarnation.boot;
        response.store = incarnation.store;
        response.durable_writable = true;
        return send_response(socket_, brf::protocol::MessageType::kHelloAck, response);
      }
      case brf::protocol::MessageType::kIngestCapacity: {
        brf::protocol::CapacityIngestRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status ingested = coordinator_.ingest_capacity(request.snapshot, request.withdrawals, request.context);
        if (!ingested) {
          return send_error(socket_, ingested.code(), ingested.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "capacity ingested"));
      }
      case brf::protocol::MessageType::kIngestPathAuthority: {
        brf::protocol::PathIngestRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status ingested = coordinator_.ingest_paths(request.snapshot, request.context);
        if (!ingested) {
          return send_error(socket_, ingested.code(), ingested.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "path authority ingested"));
      }
      case brf::protocol::MessageType::kIngestPolicy: {
        brf::protocol::PolicyIngestRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status ingested = coordinator_.ingest_policy(request.record, request.context);
        if (!ingested) {
          return send_error(socket_, ingested.code(), ingested.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "policy ingested"));
      }
      case brf::protocol::MessageType::kRegisterClaimant: {
        brf::protocol::ClaimantRegistrationRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status registered =
            coordinator_.register_claimant(request.claimant, request.generation, request.context);
        if (!registered) {
          return send_error(socket_, registered.code(), registered.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "claimant registered"));
      }
      case brf::protocol::MessageType::kFence: {
        brf::protocol::FenceRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status fenced = coordinator_.fence(request.context, request.claimant, request.claimant_generation,
                                           request.boot, request.session, request.claimant_wide);
        if (!fenced) {
          return send_error(socket_, fenced.code(), fenced.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "fence recorded"));
      }
      case brf::protocol::MessageType::kValidate:
      case brf::protocol::MessageType::kCommit: {
        brf::protocol::ReservationCreateRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        const bool dry_run = frame.type == brf::protocol::MessageType::kValidate || request.dry_run;
        Result<brf::CommitResult> outcome = coordinator_.create_reservation(
            request.context, request.terms, request.requested_id, dry_run, request.consume_holds);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::CommitResponse response;
        response.outcome = outcome.value().report.outcome;
        response.message = outcome.value().report.explanation;
        response.result = outcome.value();
        return send_commitment(socket_, std::move(response));
      }
      case brf::protocol::MessageType::kAmend: {
        brf::protocol::AmendmentRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::AmendmentResult> outcome = coordinator_.amend_reservation(
            request.context, request.target, request.target_generation, request.terms, request.dry_run);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::AmendmentResponse response;
        response.outcome = outcome.value().report.outcome;
        response.message = outcome.value().report.explanation;
        response.result = outcome.value();
        return send_commitment(socket_, std::move(response));
      }
      case brf::protocol::MessageType::kRelease:
      case brf::protocol::MessageType::kRevoke: {
        brf::protocol::ReservationRefRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::LifecycleResult> outcome =
            frame.type == brf::protocol::MessageType::kRelease
                ? coordinator_.release_reservation(request.context, request.id, request.generation)
                : coordinator_.revoke_reservation(request.context, request.id, request.generation);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::LifecycleResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = outcome.value().record.state_reason;
        response.result = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kRecall: {
        brf::protocol::RecallRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::LifecycleResult> outcome = coordinator_.recall_reservation(
            request.context, request.id, request.generation, request.effective_at, request.grace,
            request.force);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::LifecycleResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = outcome.value().record.state_reason;
        response.result = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kRevalidate: {
        brf::protocol::RevalidateRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::LifecycleResult> outcome = coordinator_.revalidate_reservation(
            request.context, request.id, request.generation, request.mark_stale);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::LifecycleResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = "revalidated";
        response.result = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kReconcileAttempt: {
        brf::protocol::AttemptRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::AttemptReconciliation> outcome =
            coordinator_.reconcile_attempt(request.context, request.attempt);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::ReconciliationResponse response;
        // A recorded refusal keeps its own outcome; only an attempt without a
        // commitment and without a recorded refusal is an invalid request.
        if (outcome.value().committed) {
          response.outcome = brf::AdmissionOutcome::kCommittable;
        } else if (outcome.value().known && !brf::outcome_is_acceptance(outcome.value().outcome)) {
          response.outcome = outcome.value().outcome;
        } else {
          response.outcome = brf::AdmissionOutcome::kInvalidRequest;
        }
        response.reconciliation = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kReconcileLifecycle: {
        brf::protocol::LifecycleReconcileRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::LifecycleResult> outcome = coordinator_.reconcile_lifecycle(request.context);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::LifecycleResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = "lifecycle reconciled";
        response.result = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kGetReservation: {
        brf::protocol::ReservationRefRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::ReservationRecord> outcome =
            coordinator_.get_reservation(request.id, request.generation);
        brf::protocol::ReservationResponse response;
        if (!outcome && outcome.code() != brf::ErrorCode::kNotFound) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        if (!outcome) {
          response.outcome = brf::AdmissionOutcome::kInvalidRequest;
          response.message = outcome.error().message;
          response.found = false;
        } else {
          response.outcome = brf::AdmissionOutcome::kCommittable;
          response.message = outcome.value().state_reason;
          response.found = true;
          response.record = outcome.value();
        }
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kQueryClaimant: {
        brf::protocol::ClaimantQueryRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<std::vector<brf::ReservationRecord>> outcome =
            coordinator_.query_claimant(request.claimant, request.include_terminal);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::ReservationListResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.records = std::move(outcome).value();
        return send_records(socket_, std::move(response));
      }
      case brf::protocol::MessageType::kQueryResource:
      case brf::protocol::MessageType::kQueryCommitted: {
        brf::protocol::QueryRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<std::vector<brf::ReservationRecord>> outcome = coordinator_.query_resource(
            request.resource, request.window, request.include_terminal);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::ReservationListResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.records = std::move(outcome).value();
        return send_records(socket_, std::move(response));
      }
      case brf::protocol::MessageType::kQueryRemaining: {
        brf::protocol::QueryRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<std::vector<brf::RemainingCapacity>> outcome =
            coordinator_.query_remaining(request.resource, request.window);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::RemainingResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.resources = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kExplainConflicts: {
        brf::protocol::ReservationCreateRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::AdmissionReport> outcome =
            coordinator_.explain_conflicts(request.terms, request.requested_id);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::ReportResponse response;
        response.outcome = outcome.value().outcome;
        response.report = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kTimeline: {
        brf::protocol::QueryRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::CapacityTimeline> outcome =
            coordinator_.query_timeline(request.resource, request.window, 64);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::TimelineResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.timeline = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kLineage: {
        brf::protocol::LineageRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::LineageView> outcome = coordinator_.query_lineage(request.id, request.generation);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::LineageResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.lineage = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kOvercommitReport: {
        if (!has_no_arguments(frame)) {
          return send_error(socket_, brf::ErrorCode::kCorrupt, "request payload has trailing bytes");
        }
        brf::protocol::OvercommitResponse response;
        Result<brf::OvercommitReport> outcome = coordinator_.overcommit_report();
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.report = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kStats: {
        if (!has_no_arguments(frame)) {
          return send_error(socket_, brf::ErrorCode::kCorrupt, "request payload has trailing bytes");
        }
        brf::protocol::StatsResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.stats = coordinator_.stats();
        response.recovery = coordinator_.recovery_report();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kDurableReplay: {
        if (!has_no_arguments(frame)) {
          return send_error(socket_, brf::ErrorCode::kCorrupt, "request payload has trailing bytes");
        }
        brf::protocol::StatsResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.stats = coordinator_.stats();
        response.recovery = coordinator_.recovery_report();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kHoldAcquire: {
        brf::protocol::HoldAcquireRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::codec::HoldRecord> outcome =
            coordinator_.acquire_hold(request.context, request.terms, request.expires_at);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::HoldResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = "hold acquired";
        response.hold = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kHoldRelease: {
        brf::protocol::HoldReleaseRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Result<brf::codec::HoldRecord> outcome =
            coordinator_.release_hold(request.context, request.id, request.generation);
        if (!outcome) {
          return send_error(socket_, outcome.error().code, outcome.error().message);
        }
        brf::protocol::HoldResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = "hold released";
        response.hold = outcome.value();
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kHoldQuery: {
        brf::protocol::HoldQueryRequest request;
        Status decoded = decode_query(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        const std::vector<brf::codec::HoldRecord> holds = coordinator_.holds();
        const auto found = std::find_if(holds.begin(), holds.end(), [&request](const brf::codec::HoldRecord& hold) {
          return hold.id == request.id && hold.generation == request.generation;
        });
        if (found == holds.end()) {
          return send_error(socket_, brf::ErrorCode::kNotFound, "hold does not exist");
        }
        brf::protocol::HoldResponse response;
        response.outcome = brf::AdmissionOutcome::kCommittable;
        response.message = found->released ? found->release_reason : "hold is live";
        response.hold = *found;
        return send_response(socket_, brf::protocol::MessageType::kOk, response);
      }
      case brf::protocol::MessageType::kSessionRelease: {
        brf::protocol::LifecycleReconcileRequest request;
        Status decoded = decode_request(frame, request);
        if (!decoded) return send_error(socket_, decoded.code(), decoded.error().message);
        Status released = coordinator_.release_session(request.context);
        if (!released) {
          return send_error(socket_, released.code(), released.error().message);
        }
        return send_response(socket_, brf::protocol::MessageType::kOk,
                             status_of(brf::AdmissionOutcome::kCommittable, "session released"));
      }
      case brf::protocol::MessageType::kShutdown:
        return send_error(socket_, brf::ErrorCode::kCorrupt, "request payload has trailing bytes");
      default:
        return send_error(socket_, brf::ErrorCode::kUnsupported,
                          std::string("unsupported message type: ") + brf::protocol::to_string(frame.type));
    }
  }

  brf::ReservationCoordinator& coordinator_;
  brf::TcpSocket socket_;
  bool shutdown_requested_ = false;
  std::atomic<bool> stop_{false};
};

/// Reads the command line. Everything it does not understand is an error: an
/// option that is silently dropped would serve another store or another port.
[[nodiscard]] Result<ServerOptions> parse_options(int argc, char** argv) {
  ServerOptions options;
  std::vector<std::string> seen;
  for (int i = 1; i < argc; ++i) {
    const std::string name = argv[i];
    if (name != "--store" && name != "--port" && name != "--port-file" && name != "--epoch-file") {
      return brf::make_error(brf::ErrorCode::kInvalidArgument, "unknown argument: " + name);
    }
    if (std::find(seen.begin(), seen.end(), name) != seen.end()) {
      return brf::make_error(brf::ErrorCode::kInvalidArgument, name + " is given twice");
    }
    seen.push_back(name);
    if (i + 1 >= argc || argv[i + 1][0] == '\0' || std::strncmp(argv[i + 1], "--", 2) == 0) {
      return brf::make_error(brf::ErrorCode::kInvalidArgument, name + " needs a value");
    }
    const std::string value = argv[++i];
    if (name == "--store") {
      options.store_directory = value;
    } else if (name == "--port-file") {
      options.port_file = value;
    } else if (name == "--epoch-file") {
      options.epoch_file = value;
    } else {
      Result<std::uint64_t> port = brf::parse_uint64_decimal(value);
      if (!port || port.value() > 65535) {
        return brf::make_error(brf::ErrorCode::kInvalidArgument, "--port must be a number from 0 to 65535");
      }
      options.port = static_cast<std::uint16_t>(port.value());
    }
  }
  if (options.store_directory.empty()) {
    return brf::make_error(brf::ErrorCode::kInvalidArgument, "--store is required");
  }
  return options;
}

[[nodiscard]] bool has_flag(int argc, char** argv, const char* name) {
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], name) == 0) return true;
  }
  return false;
}

[[nodiscard]] bool write_file(const std::string& path, const std::string& text) {
  if (path.empty()) return true;
  std::FILE* file = std::fopen(path.c_str(), "wb");
  if (file == nullptr) return false;
  const bool written = std::fwrite(text.data(), 1, text.size(), file) == text.size();
  return std::fclose(file) == 0 && written;
}

}  // namespace

int main(int argc, char** argv) {
  if (has_flag(argc, argv, "--help")) {
    std::printf(
        "brf-coordinator --store <dir> [--port <n>] [--port-file <path>] [--epoch-file <path>]\n"
        "  Serves the Bandwidth Reservation Fabric over loopback TCP.\n"
        "  Port 0 selects an ephemeral port, reported on stdout as LISTENING <port>.\n");
    return 0;
  }
  Result<ServerOptions> parsed = parse_options(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "brf-coordinator: %s\n", parsed.error().message.c_str());
    return 2;
  }
  const ServerOptions options = parsed.value();

  // The port comes first: opening the store advances its durable epoch, and a
  // coordinator that cannot serve must leave the store as it is.
  Result<brf::TcpListener> listener = brf::TcpListener::bind_loopback(options.port);
  if (!listener) {
    std::fprintf(stderr, "brf-coordinator: bind failed: %s\n", listener.error().message.c_str());
    return 2;
  }

  brf::CoordinatorConfig config;
  config.store_directory = options.store_directory;
  brf::RecoveryReport report;
  Result<std::unique_ptr<brf::ReservationCoordinator>> opened =
      brf::ReservationCoordinator::open(config, &report);
  if (!opened) {
    std::fprintf(stderr, "brf-coordinator: failed to open the store: %s\n",
                 opened.error().message.c_str());
    return 2;
  }
  std::unique_ptr<brf::ReservationCoordinator> coordinator = std::move(opened.value());

  const brf::CoordinatorIncarnation incarnation = coordinator->incarnation();
  for (const auto& [path, text] :
       {std::pair<std::string, std::string>{options.port_file, std::to_string(listener.value().port())},
        std::pair<std::string, std::string>{options.epoch_file, brf::to_string(incarnation.epoch)}}) {
    if (!write_file(path, text)) {
      std::fprintf(stderr, "brf-coordinator: %s could not be written\n", path.c_str());
      return 2;
    }
  }
  std::printf("LISTENING %u\n", static_cast<unsigned>(listener.value().port()));
  std::printf("EPOCH %s\n", brf::to_string(incarnation.epoch).c_str());
  std::printf("BOOT %s\n", incarnation.boot.to_hex().c_str());
  std::printf("STORE %s\n", incarnation.store.to_hex().c_str());
  std::printf("RECOVERED torn_tail=%d records=%llu snapshot=%d\n",
              report.torn_tail_truncated ? 1 : 0,
              static_cast<unsigned long long>(report.records_replayed),
              report.snapshot_loaded ? 1 : 0);
  std::fflush(stdout);

  std::mutex sessions_mutex;
  std::vector<std::shared_ptr<Session>> sessions;
  // A session thread sets its flag as its last act; finished sessions are
  // joined and dropped at the next accept instead of being kept until exit.
  struct Worker {
    std::shared_ptr<Session> session;
    std::shared_ptr<std::atomic<bool>> exited;
    std::thread thread;
    bool refused = false;
  };
  std::vector<Worker> workers;
  std::atomic<bool> stop{false};
  std::atomic<bool> shutdown_requested{false};
  const std::uint16_t port = listener.value().port();

  const auto drop_finished = [&workers, &sessions, &sessions_mutex]() {
    for (auto it = workers.begin(); it != workers.end();) {
      if (it->exited->load()) {
        it->thread.join();
        {
          std::lock_guard<std::mutex> guard(sessions_mutex);
          sessions.erase(std::remove(sessions.begin(), sessions.end(), it->session), sessions.end());
        }
        it = workers.erase(it);
      } else {
        ++it;
      }
    }
  };
  const auto count = [&workers](bool refused) {
    return static_cast<std::size_t>(std::count_if(
        workers.begin(), workers.end(), [refused](const Worker& worker) { return worker.refused == refused; }));
  };

  bool accept_failed = false;
  while (!stop.load()) {
    Result<brf::TcpSocket> socket = listener.value().accept();
    if (stop.load()) {
      break;  // Woken by the connection a shutdown request makes.
    }
    if (!socket) {
      // One connection that could not be accepted is no reason to stop serving
      // the others. The short wait keeps a lasting failure from spinning.
      if (!accept_failed) {
        std::fprintf(stderr, "brf-coordinator: %s\n", socket.error().message.c_str());
        accept_failed = true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      continue;
    }
    accept_failed = false;
    drop_finished();
    // A session whose peer has just closed is about to end: it is given a
    // moment before a new peer is refused because of it.
    for (int round = 0; round < 20 && count(false) >= options.max_connections; ++round) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
      drop_finished();
    }
    const bool refused = count(false) >= options.max_connections;
    if (refused && count(true) >= options.max_connections) {
      continue;  // Too many refused peers are still connected: closed at once.
    }
    auto session = std::make_shared<Session>(*coordinator, std::move(socket.value()));
    {
      std::lock_guard<std::mutex> guard(sessions_mutex);
      sessions.push_back(session);
    }
    auto exited = std::make_shared<std::atomic<bool>>(false);
    const auto run = [session, exited, port, refused, limit = options.max_connections, &stop,
                      &shutdown_requested]() {
      try {
        if (refused) {
          session->refuse(brf::make_error(brf::ErrorCode::kResourceExhausted,
                                          "the coordinator already serves its limit of " +
                                              std::to_string(limit) + " connections"));
        } else {
          Status served = session->serve();
          (void)served;
        }
      } catch (const std::exception& failure) {
        // One request that runs out of memory ends its session, not the service.
        std::fprintf(stderr, "brf-coordinator: a session failed: %s\n", failure.what());
      }
      if (session->shutdown_requested()) {
        shutdown_requested.store(true);
        stop.store(true);
        // The accept loop is blocked in accept(); a loopback connection wakes
        // it so that it sees the stop flag.
        Result<brf::TcpSocket> wake = brf::connect_loopback(port);
        (void)wake;
      }
      session->close();
      exited->store(true);
    };
    workers.push_back(Worker{session, exited, std::thread{}, refused});
    try {
      workers.back().thread = std::thread(run);
    } catch (const std::system_error& failure) {
      std::fprintf(stderr, "brf-coordinator: a session could not be started: %s\n", failure.what());
      workers.pop_back();
      session->close();
      std::lock_guard<std::mutex> guard(sessions_mutex);
      sessions.erase(std::remove(sessions.begin(), sessions.end(), session), sessions.end());
    }
    if (shutdown_requested.load()) {
      break;
    }
  }

  listener.value().close();
  {
    std::lock_guard<std::mutex> guard(sessions_mutex);
    for (const std::shared_ptr<Session>& session : sessions) {
      session->stop();
      session->close();
    }
  }
  for (Worker& worker : workers) {
    worker.thread.join();
  }
  coordinator->begin_shutdown();
  Status flushed = coordinator->flush();
  if (!flushed) {
    std::fprintf(stderr, "brf-coordinator: the store could not be flushed: %s\n",
                 flushed.error().message.c_str());
    return 2;
  }
  std::printf("STOPPED\n");
  std::fflush(stdout);
  brf::transport_shutdown();
  return 0;
}