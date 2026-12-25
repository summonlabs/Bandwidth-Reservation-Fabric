// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Contracts of the wire protocol, the transport and the programs built on them.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "brf/brf.hpp"
#include "support/fixtures.hpp"
#include "support/process.hpp"
#include "support/test_harness.hpp"

#ifndef _WIN32
#include <fcntl.h>
#endif

using namespace brf;  // NOLINT(google-build-using-namespace)
using namespace brf::test;

namespace {

constexpr std::int64_t kGbit = 1000000000LL;

/// Everything a program printed until it ended or, for a program that would now
/// run on its own for ever, until it was stopped.
struct Run {
  std::vector<std::string> lines;
  int exit_code = -1;
  bool serving = false;

  [[nodiscard]] bool contains(const std::string& text) const {
    for (const std::string& line : lines) {
      if (line.find(text) != std::string::npos) return true;
    }
    return false;
  }

  [[nodiscard]] std::string value(const std::string& key) const {
    for (const std::string& line : lines) {
      const std::size_t position = line.find(" " + key + "=");
      if (position == std::string::npos) continue;
      const std::size_t start = position + key.size() + 2;
      const std::size_t end = line.find(' ', start);
      return line.substr(start, end == std::string::npos ? std::string::npos : end - start);
    }
    return {};
  }
};

[[nodiscard]] Run run_program(const std::string& program, const std::vector<std::string>& arguments) {
  Run run;
  Result<ChildProcess> child = ChildProcess::spawn(program, arguments);
  if (!child) {
    report_note("spawn failed: " + child.error().message);
    return run;
  }
  for (;;) {
    Result<std::string> line = child.value().read_line();
    if (!line) break;
    run.lines.push_back(line.value());
    if (line.value().rfind("LISTENING ", 0) == 0 || line.value().rfind("DURABLE ", 0) == 0) {
      run.serving = true;
      child.value().kill();
      break;
    }
  }
  run.exit_code = child.value().wait();
  return run;
}

/// A live coordinator that is stopped at the end of the case.
struct Server {
  explicit Server(const std::string& store) {
    Result<ChildProcess> child =
        ChildProcess::spawn(BRF_COORDINATOR_EXECUTABLE, {"--store", store, "--port", "0"});
    if (!child) {
      report_note("coordinator spawn failed: " + child.error().message);
      return;
    }
    process = std::move(child.value());
    while (port == 0 || epoch.value() == 0) {
      Result<std::string> line = process.read_line();
      if (!line) break;
      if (line.value().rfind("LISTENING ", 0) == 0) {
        port = static_cast<std::uint16_t>(parse_uint64_decimal(line.value().substr(10)).value());
      } else if (line.value().rfind("EPOCH ", 0) == 0) {
        epoch = FabricEpoch(parse_uint64_decimal(line.value().substr(6)).value());
      }
    }
  }

  [[nodiscard]] Run probe(std::uint64_t seed_number, const std::vector<std::string>& arguments) const {
    std::vector<std::string> full = {"--port", std::to_string(port), "--seed", std::to_string(seed_number)};
    full.insert(full.end(), arguments.begin(), arguments.end());
    return run_program(BRF_PROBE_EXECUTABLE, full);
  }

  [[nodiscard]] bool declare(std::int64_t capacity = 100 * kGbit) const {
    return probe(1, {"seed", "--resource", "r1", "--capacity", std::to_string(capacity)}).exit_code == 0;
  }

  ChildProcess process;
  std::uint16_t port = 0;
  FabricEpoch epoch;
};

struct Answer {
  Status received;
  protocol::MessageType type = protocol::MessageType::kError;
  std::string payload;
  protocol::ErrorResponse refusal;

  [[nodiscard]] bool ok() const { return received.has_value() && type == protocol::MessageType::kOk; }
  [[nodiscard]] bool refused(ErrorCode code) const {
    return received.has_value() && type == protocol::MessageType::kError && refusal.code == code;
  }
};

[[nodiscard]] Answer read_answer(TcpSocket& socket) {
  Answer answer;
  Result<protocol::Frame> frame = socket.read_frame(protocol::kMaxFrameBytes);
  if (!frame) {
    answer.received = frame.error();
    return answer;
  }
  answer.type = frame.value().type;
  answer.payload = frame.value().payload;
  if (answer.type == protocol::MessageType::kError) {
    Reader reader(answer.payload);
    answer.received = protocol::decode(reader, answer.refusal);
  }
  return answer;
}

[[nodiscard]] Answer ask(TcpSocket& socket, protocol::MessageType type, const std::string& payload) {
  Status sent = socket.write_frame(type, payload);
  if (!sent) {
    Answer answer;
    answer.received = sent;
    return answer;
  }
  return read_answer(socket);
}

template <class Message>
[[nodiscard]] std::string encoded(const Message& message) {
  Writer writer(256);
  protocol::encode(writer, message);
  return writer.take();
}

template <class Message>
[[nodiscard]] bool decoded(const Answer& answer, Message& message) {
  if (!answer.ok()) return false;
  Reader reader(answer.payload);
  Status status = protocol::decode(reader, message);
  return status.has_value() && reader.exhausted();
}

[[nodiscard]] Identity128 identity(std::uint64_t index) {
  return Identity128::derive(Identity128::from_hex("c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0").value(), index);
}

[[nodiscard]] codec::RequestContext context_for(FabricEpoch epoch, std::uint64_t attempt) {
  return context_of(epoch, identity(1), ClaimantGeneration(1), identity(1000 + attempt));
}

[[nodiscard]] ReservationTerms terms_for(std::int64_t amount) {
  const std::int64_t start = SystemClock{}.now().ns + kHour;
  ReservationTerms terms;
  terms.claimant = identity(1);
  terms.claimant_generation = ClaimantGeneration(1);
  terms.binding_kind = BindingKind::kResources;
  terms.resources.push_back(name_of("r1"));
  terms.interval = window_of(start, start + kMinute);
  terms.amount = Bandwidth{amount};
  terms.policy = policy_of("fabric-default");
  return terms;
}

[[nodiscard]] protocol::ReservationCreateRequest creation(FabricEpoch epoch, std::uint64_t attempt,
                                                          std::int64_t amount) {
  protocol::ReservationCreateRequest request;
  request.context = context_for(epoch, attempt);
  request.terms = terms_for(amount);
  return request;
}

[[nodiscard]] bool inheritable(const TcpSocket& socket) {
#ifdef _WIN32
  DWORD flags = 0;
  return ::GetHandleInformation(reinterpret_cast<HANDLE>(socket.raw_handle()), &flags) == 0 ||
         (flags & HANDLE_FLAG_INHERIT) != 0;
#else
  const int flags = ::fcntl(static_cast<int>(socket.raw_handle()), F_GETFD);
  return flags < 0 || (flags & FD_CLOEXEC) == 0;
#endif
}

}  // namespace

// --- framing and transport ----------------------------------------------------

BRF_TEST(contract_network, a_payload_is_bounded_by_the_frame_that_carries_it) {
  Result<TcpListener> listener = TcpListener::bind_loopback(0);
  BRF_REQUIRE(listener.has_value());
  Result<TcpSocket> sender = connect_loopback(listener.value().port());
  BRF_REQUIRE(sender.has_value());
  Result<TcpSocket> receiver = listener.value().accept();
  BRF_REQUIRE(receiver.has_value());
  // Nobody reads: a frame that is sent after all fails instead of waiting.
  receiver.value().close();
  // One byte more than fits beside the header: every reader would refuse it.
  const std::string payload(protocol::kMaxFrameBytes - protocol::kFrameHeaderBytes + 1, 'x');
  BRF_CHECK_EQ(sender.value().write_frame(protocol::MessageType::kOk, payload).code(),
               ErrorCode::kResourceExhausted);
}

BRF_TEST(contract_network, a_frame_cut_short_is_not_an_orderly_close) {
  const std::string frame = protocol::encode_frame(protocol::MessageType::kOk, "payload");
  for (const std::size_t length : {std::size_t{5}, protocol::kFrameHeaderBytes, frame.size() - 1}) {
    Result<TcpListener> listener = TcpListener::bind_loopback(0);
    BRF_REQUIRE(listener.has_value());
    Result<TcpSocket> sender = connect_loopback(listener.value().port());
    BRF_REQUIRE(sender.has_value());
    Result<TcpSocket> receiver = listener.value().accept();
    BRF_REQUIRE(receiver.has_value());
    BRF_CHECK_OK(sender.value().write_bytes(frame.substr(0, length)));
    sender.value().close();
    BRF_CHECK_EQ(receiver.value().read_frame(protocol::kMaxFrameBytes).code(), ErrorCode::kCorrupt);
  }
}

BRF_TEST(contract_network, decoding_refuses_oversized_and_unassigned_frames) {
  const std::string oversized =
      protocol::encode_frame(protocol::MessageType::kOk, std::string(protocol::kMaxFrameBytes, 'x'));
  BRF_CHECK_EQ(protocol::decode_frame(oversized).code(), ErrorCode::kResourceExhausted);
  // 70 lies between the assigned numbers and names no message.
  const std::string unassigned = protocol::encode_frame(static_cast<protocol::MessageType>(70), "x");
  BRF_CHECK_EQ(protocol::decode_frame(unassigned).code(), ErrorCode::kUnsupported);
  BRF_CHECK(protocol::decode_frame(protocol::encode_frame(protocol::MessageType::kOk, "x")).has_value());
}

BRF_TEST(contract_network, a_child_process_does_not_inherit_a_connection) {
  Result<TcpListener> listener = TcpListener::bind_loopback(0);
  BRF_REQUIRE(listener.has_value());
  Result<TcpSocket> client = connect_loopback(listener.value().port());
  BRF_REQUIRE(client.has_value());
  Result<TcpSocket> accepted = listener.value().accept();
  BRF_REQUIRE(accepted.has_value());
  BRF_CHECK(!inheritable(client.value()));
  BRF_CHECK(!inheritable(accepted.value()));
}

// --- requests -------------------------------------------------------------------

BRF_TEST(contract_network, a_request_with_trailing_bytes_takes_no_effect) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  const Answer refused = ask(socket.value(), protocol::MessageType::kCommit,
                             encoded(creation(server.epoch, 1, kGbit)) + "extra");
  BRF_CHECK(refused.refused(ErrorCode::kCorrupt));
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kCommit, {}).refused(ErrorCode::kCorrupt));
  protocol::StatsResponse stats;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kStats, {}), stats));
  BRF_CHECK_EQ(stats.stats.commits, std::uint64_t{0});
}

BRF_TEST(contract_network, a_malformed_shutdown_request_does_not_stop_the_coordinator) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  const Answer refused = ask(socket.value(), protocol::MessageType::kShutdown, "not a shutdown");
  BRF_CHECK(refused.refused(ErrorCode::kCorrupt));
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kStats, {}).ok());
}

BRF_TEST(contract_network, a_greeting_of_another_protocol_version_is_refused) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  protocol::HelloRequest request;
  request.client = identity(1);
  request.client_name = "future";
  request.protocol_version = static_cast<std::uint16_t>(kWireProtocolVersion + 1);
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kHello, encoded(request))
                .refused(ErrorCode::kUnsupported));
}

BRF_TEST(contract_network, a_refusal_names_its_own_outcome) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  const Answer stale = ask(socket.value(), protocol::MessageType::kCommit,
                           encoded(creation(FabricEpoch(server.epoch.value() + 7), 1, kGbit)));
  BRF_CHECK(stale.refused(ErrorCode::kStaleEpoch));
  BRF_CHECK_EQ(stale.refusal.outcome, AdmissionOutcome::kStaleEpoch);

  // A refusal that is durable keeps its outcome when it is reconciled.
  protocol::CommitResponse refused;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kCommit,
                          encoded(creation(server.epoch, 2, 900 * kGbit))),
                      refused));
  BRF_CHECK_EQ(refused.outcome, AdmissionOutcome::kInsufficientCapacity);
  protocol::AttemptRequest attempt;
  attempt.context = context_for(server.epoch, 3);
  attempt.attempt = identity(1002);
  protocol::ReconciliationResponse reconciled;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kReconcileAttempt, encoded(attempt)),
                      reconciled));
  BRF_CHECK_EQ(reconciled.outcome, AdmissionOutcome::kInsufficientCapacity);
}

BRF_TEST(contract_network, reads_refuse_an_old_epoch_and_a_fenced_boot) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());

  protocol::QueryRequest query;
  query.context = context_for(server.epoch, 1);
  query.resource = name_of("r1");
  query.window = terms_for(kGbit).interval;
  protocol::ClaimantQueryRequest claimant;
  claimant.context = query.context;
  claimant.claimant = identity(1);
  protocol::ReservationRefRequest reference;
  reference.context = query.context;
  reference.id = identity(2);
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kQueryRemaining, encoded(query)).ok());
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kQueryClaimant, encoded(claimant)).ok());
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kGetReservation, encoded(reference)).ok());

  protocol::QueryRequest old = query;
  old.context.asserted_epoch = FabricEpoch(server.epoch.value() + 7);
  for (const protocol::MessageType type :
       {protocol::MessageType::kQueryRemaining, protocol::MessageType::kQueryResource,
        protocol::MessageType::kTimeline}) {
    BRF_CHECK(ask(socket.value(), type, encoded(old)).refused(ErrorCode::kStaleEpoch));
  }

  protocol::FenceRequest fence;
  fence.context = context_of(server.epoch, identity(9), ClaimantGeneration(1), identity(9));
  fence.boot = query.context.publisher_boot;
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kFence, encoded(fence)).ok());
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kQueryRemaining, encoded(query))
                .refused(ErrorCode::kFencedClaimant));
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kQueryClaimant, encoded(claimant))
                .refused(ErrorCode::kFencedClaimant));
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kGetReservation, encoded(reference))
                .refused(ErrorCode::kFencedClaimant));
}

BRF_TEST(contract_network, a_failed_query_is_not_answered_as_an_empty_success) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  protocol::QueryRequest query;
  query.context = context_for(server.epoch, 1);
  query.resource = name_of("nowhere");
  query.window = terms_for(kGbit).interval;
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kQueryRemaining, encoded(query))
                .refused(ErrorCode::kNotFound));
}

BRF_TEST(contract_network, a_hold_query_answers_the_named_hold) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.probe(1, {"seed", "--resource", "r1", "--max-hold-ttl-seconds", "900"}).exit_code == 0);
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  protocol::HoldAcquireRequest acquire;
  acquire.context = context_for(server.epoch, 1);
  acquire.terms = terms_for(3 * kGbit);
  acquire.expires_at = Timestamp{SystemClock{}.now().ns + 10 * kMinute};
  protocol::HoldResponse hold;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kHoldAcquire, encoded(acquire)), hold));

  protocol::HoldReleaseRequest query;
  query.context = context_for(server.epoch, 2);
  query.id = hold.hold.id;
  query.generation = hold.hold.generation;
  protocol::HoldResponse found;
  BRF_CHECK(decoded(ask(socket.value(), protocol::MessageType::kHoldQuery, encoded(query)), found));
  BRF_CHECK(found.hold.id == hold.hold.id);
  BRF_CHECK_EQ(found.hold.amount.bps, 3 * kGbit);
  query.id = identity(77);
  BRF_CHECK(ask(socket.value(), protocol::MessageType::kHoldQuery, encoded(query))
                .refused(ErrorCode::kNotFound));
}

// --- sessions -------------------------------------------------------------------

BRF_TEST(contract_network, a_malformed_frame_is_refused_with_a_reason) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  std::string corrupt = protocol::encode_frame(protocol::MessageType::kStats, "x");
  corrupt.back() = 'y';
  Writer header(protocol::kFrameHeaderBytes);
  header.u32(protocol::kFrameMagic);
  header.u32(static_cast<std::uint32_t>(protocol::kMaxFrameBytes + 1));
  header.u32(0);
  header.u16(static_cast<std::uint16_t>(protocol::MessageType::kStats));
  header.u16(kWireProtocolVersion);
  const std::vector<std::pair<std::string, ErrorCode>> cases = {
      {std::string(protocol::kFrameHeaderBytes, '?'), ErrorCode::kCorrupt},
      {corrupt, ErrorCode::kCorrupt},
      {header.buffer(), ErrorCode::kResourceExhausted}};
  for (const auto& [bytes, code] : cases) {
    Result<TcpSocket> socket = connect_loopback(server.port);
    BRF_REQUIRE(socket.has_value());
    BRF_CHECK_OK(socket.value().write_bytes(bytes));
    BRF_CHECK(read_answer(socket.value()).refused(code));
    // After the reason the connection ends in order.
    BRF_CHECK_EQ(socket.value().read_frame(protocol::kMaxFrameBytes).code(), ErrorCode::kCancelled);
  }
}

BRF_TEST(contract_network, a_connection_above_the_limit_hears_the_reason) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  std::vector<TcpSocket> served;
  for (int index = 0; index < 32; ++index) {
    Result<TcpSocket> socket = connect_loopback(server.port);
    BRF_REQUIRE(socket.has_value());
    BRF_REQUIRE(ask(socket.value(), protocol::MessageType::kStats, {}).ok());
    served.push_back(std::move(socket.value()));
  }
  Result<TcpSocket> refused = connect_loopback(server.port);
  BRF_REQUIRE(refused.has_value());
  BRF_CHECK(ask(refused.value(), protocol::MessageType::kStats, {}).refused(ErrorCode::kResourceExhausted));
}

BRF_TEST(contract_network, an_answer_larger_than_a_frame_is_marked_and_the_session_goes_on) {
  constexpr std::uint32_t kMembers = 2500;
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  Result<TcpSocket> socket = connect_loopback(server.port);
  BRF_REQUIRE(socket.has_value());
  protocol::PolicyIngestRequest policy;
  policy.context = context_for(server.epoch, 1);
  policy.record = permissive_policy("wide");
  policy.record.max_series_members = 4096;
  BRF_REQUIRE(ask(socket.value(), protocol::MessageType::kIngestPolicy, encoded(policy)).ok());

  protocol::ReservationCreateRequest create = creation(server.epoch, 2, kGbit);
  create.terms.policy = policy_of("wide");
  create.terms.recurrence.enabled = true;
  create.terms.recurrence.period = Duration{2 * kMinute};
  create.terms.recurrence.count = kMembers;
  protocol::CommitResponse committed;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kCommit, encoded(create)), committed));
  BRF_CHECK_EQ(committed.outcome, AdmissionOutcome::kCommittable);
  BRF_CHECK_EQ(committed.result.series.members.size(), std::size_t{kMembers});
  BRF_CHECK(committed.message.find("omitted") != std::string::npos);

  protocol::ClaimantQueryRequest query;
  query.context = context_for(server.epoch, 3);
  query.claimant = identity(1);
  protocol::ReservationListResponse list;
  BRF_REQUIRE(decoded(ask(socket.value(), protocol::MessageType::kQueryClaimant, encoded(query)), list));
  BRF_CHECK(list.truncated);
  BRF_CHECK(!list.records.empty());
  BRF_CHECK(list.records.size() < std::size_t{kMembers});
}

// --- the coordinator program ------------------------------------------------------

BRF_TEST(contract_network, a_coordinator_without_its_port_leaves_the_store_alone) {
  TempDir directory;
  const auto epoch_after_open = [&directory]() {
    CoordinatorConfig config;
    config.store_directory = directory.str();
    Result<std::unique_ptr<ReservationCoordinator>> opened = ReservationCoordinator::open(config);
    return opened ? opened.value()->incarnation().epoch.value() : std::uint64_t{0};
  };
  const std::uint64_t before = epoch_after_open();
  BRF_REQUIRE(before != 0);
  Result<TcpListener> occupied = TcpListener::bind_loopback(0);
  BRF_REQUIRE(occupied.has_value());
  const Run run = run_program(BRF_COORDINATOR_EXECUTABLE,
                              {"--store", directory.str(), "--port", std::to_string(occupied.value().port())});
  BRF_CHECK(!run.serving);
  BRF_CHECK_EQ(run.exit_code, 2);
  BRF_CHECK_EQ(epoch_after_open(), before + 1);
}

BRF_TEST(contract_network, the_coordinator_refuses_command_lines_it_does_not_understand) {
  TempDir directory;
  const std::string store = directory.str();
  const std::vector<std::vector<std::string>> refused = {
      {"--store", store, "--port", "1x"},    {"--store", store, "--port", "-1"},
      {"--store", store, "--port", "70000"}, {"--store", store, "--prot", "0"},
      {"--store", store, "--port"},          {"--store", store, "--store", store},
      {"--store", store, "stray"},           {"--port", "0"}};
  for (const std::vector<std::string>& arguments : refused) {
    const Run run = run_program(BRF_COORDINATOR_EXECUTABLE, arguments);
    BRF_CHECK(!run.serving);
    BRF_CHECK_EQ(run.exit_code, 2);
  }
}

BRF_TEST(contract_network, the_coordinator_reports_a_port_file_it_cannot_write) {
  TempDir directory;
  const Run run = run_program(BRF_COORDINATOR_EXECUTABLE,
                              {"--store", directory.str(), "--port", "0", "--port-file",
                               directory.str() + "/missing/folder/port"});
  BRF_CHECK(!run.serving);
  BRF_CHECK_EQ(run.exit_code, 2);
}

// --- the probe program --------------------------------------------------------------

BRF_TEST(contract_network, the_probe_refuses_what_it_does_not_understand) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  const std::vector<std::vector<std::string>> refused = {
      {"commit", "--amout", "5"},
      {"commit", "--amount", "--start", "+60"},
      {"commit", "--amount", "1000", "--amount", "2000"},
      {"commit", "--epoch", std::to_string(server.epoch.value()) + "x"},
      {"remaining", "--ttl-seconds", "5"}};
  std::uint64_t seed_number = 3;
  for (const std::vector<std::string>& arguments : refused) {
    BRF_CHECK_EQ(server.probe(seed_number++, arguments).exit_code, 1);
  }
  const std::string wrapped = std::to_string(static_cast<unsigned>(server.port) + 65536U);
  BRF_CHECK_EQ(run_program(BRF_PROBE_EXECUTABLE, {"--port", wrapped, "hello"}).exit_code, 1);
  BRF_CHECK_EQ(server.probe(1, {"stats"}).value("commits"), std::string("0"));
}

BRF_TEST(contract_network, the_probe_reports_a_failed_query) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  const Run run = server.probe(1, {"remaining", "--resource", "nowhere"});
  BRF_CHECK_EQ(run.exit_code, 1);
  BRF_CHECK(run.contains("ERR "));
}

BRF_TEST(contract_network, the_probe_calls_only_a_commitment_durable) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare(kGbit));
  const Run run = server.probe(1, {"commit-then-hang", "--amount", std::to_string(5 * kGbit)});
  BRF_CHECK(!run.contains("DURABLE"));
  BRF_CHECK_EQ(run.exit_code, 3);
}

BRF_TEST(contract_network, a_claimant_wide_fence_fences_the_claimant) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  const std::string claimant = identity(5).to_hex();
  const Run fence = server.probe(6, {"fence-session", "--boot", identity(6).to_hex(), "--session",
                                     identity(7).to_hex(), "--claimant", claimant, "--claimant-wide"});
  BRF_CHECK_EQ(fence.exit_code, 0);
  const Run commit = server.probe(8, {"commit", "--claimant", claimant});
  BRF_CHECK_EQ(commit.exit_code, 1);
  BRF_CHECK(commit.contains("CLAIMANT_FENCED"));
}

BRF_TEST(contract_network, a_release_by_the_probe_does_not_replace_the_attempt_of_the_commit) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  const std::int64_t start = SystemClock{}.now().ns / kHour * kHour + 2 * kHour;
  const std::vector<std::string> commit = {"commit", "--start", format_timestamp(Timestamp{start}), "--end",
                                           format_timestamp(Timestamp{start + kHour})};
  const Run first = server.probe(3, commit);
  BRF_REQUIRE(first.exit_code == 0);
  BRF_CHECK_EQ(server.probe(3, {"release", "--id", first.value("id")}).exit_code, 0);
  // The retried commit is still answered from its own record.
  const Run retried = server.probe(3, commit);
  BRF_CHECK_EQ(retried.value("reply"), std::string("replayed"));
  BRF_CHECK_EQ(retried.value("id"), first.value("id"));
}

BRF_TEST(contract_network, the_probe_releases_for_the_claimant_it_committed_for) {
  TempDir directory;
  Server server(directory.str());
  BRF_REQUIRE(server.port != 0);
  BRF_REQUIRE(server.declare());
  const std::string claimant = identity(5).to_hex();
  const Run commit = server.probe(3, {"commit", "--claimant", claimant});
  BRF_REQUIRE(commit.exit_code == 0);
  BRF_CHECK_EQ(server.probe(3, {"release", "--id", commit.value("id"), "--claimant", claimant}).exit_code, 0);
}
