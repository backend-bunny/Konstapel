// Package conformance is the reusable conformance suite for remote
// reporting and scan providers of the konstapel.provider.v1 protocol
// (add-external-assessment-providers tasks 6.1.1 and 6.1.2). A provider
// author runs it from their own module's tests against their provider
// endpoint; it imports only the public protocol types and kit, never
// Konstapel's internal packages.
//
// The suite plays the host. It generates throwaway mutual TLS material,
// asks the Target to serve the provider with the server side of it, and
// then checks, over the wire:
//
//   - credentials: the authorized host is admitted; a client without a
//     certificate, one signed by a foreign CA under the authorized name, and
//     one of the trusted CA under another name are refused;
//   - malformed requests: wrong protocol or contract version, a missing
//     inventory or deadline, a subject outside the scope, an unwritten
//     payload version, and evaluations with a mismatched digest, an
//     unsupported evaluator version or no evaluation time are refused with
//     their protocol reason;
//   - malformed responses: every response passes the kit Client's checks;
//   - negative scope: a collection attributes evidence, supplements and
//     limitations only to the frozen inventory's subjects and expected
//     checks, and never mentions a subject the source holds outside it
//     (Reporting.Outside);
//   - bounded transfer: results arrive in bounded, contiguous chunks that
//     match their size and digest, resume at an offset, and an offset past
//     the result, an unknown result, an oversized payload or payload chunk
//     are refused;
//   - duplicate operations: a repeated Collect stages an equivalent result,
//     an acknowledgement with the wrong digest is refused and releases
//     nothing, a repeated acknowledgement is harmless, and acknowledging
//     one result does not release another;
//   - deterministic evaluation: the same captured payload, evaluation time
//     and checks give the same observations on every call and connection.
//
// Run reports each failure as a *Violation whose Kind names the broken
// rule. RunMutations proves the suite is not vacuous for a case: it breaks
// the provider deliberately, once per entry of its mutation catalogue, and
// requires each break to be reported with its own Kind. Mutations act
// through ServeConfig's hooks, which Kit applies; a Target serving another
// implementation can run the suite but not the mutations.
//
// # Scan providers
//
// CheckScan, RunScan and RunScanMutations are the scan section, for a Scan
// case: a provider serving CAPABILITY_SCAN, the frozen scan input of one
// run, and the provider's Work, through which the suite makes attempts
// succeed or fail, lets cancelled work stop, and sees whether work runs and
// until when its runtime lets it run. Over the wire it checks:
//
//   - scan input: a Start whose input is not scan input version 1 exactly
//     (not canonical, an unknown member, another version, another
//     contract) or whose scope is not the input's cluster and namespace
//     subjects is ERROR_REASON_INVALID_REQUEST, an input that does not
//     match the key's digest is ERROR_REASON_DIGEST_MISMATCH, and no
//     refused Start starts work;
//   - idempotent Start: concurrent first Starts of one key and retries on
//     the same or a fresh connection, with a later deadline, and after the
//     operation ended return the one operation and start one logical scan;
//   - conflicting input: the same key with another input digest is
//     ERROR_REASON_OPERATION_CONFLICT and changes nothing;
//   - operation state: no operation goes back to PENDING once running, back
//     to work once cancelling, or out of a terminal state, or changes its
//     key, creation time or result; succeeded work is reported SUCCEEDED;
//     unknown operations are ERROR_REASON_NOT_FOUND;
//   - cancellation: Cancel of running work leaves it CANCELING or ended,
//     a repeated Cancel succeeds, CANCELED is never reported while the
//     work still runs, and Cancel of a terminal operation changes nothing,
//     its result included;
//   - budget: the work's runtime bound is at most the frozen deadline and
//     the input's timeoutSeconds after the Start (within BoundTolerance),
//     also after a retry with a later deadline; no operation reports more
//     attempts than the input's maxAttempts, and no attempt runs after
//     that many failed;
//   - results: a succeeded operation's result arrives through the bounded,
//     resumable transfer, stays within the input's subject-check pairs and
//     never mentions an Outside subject, and its acknowledgement is checked
//     as a collection result's is; malformed requests and responses and
//     credentials as for reporting providers.
//
// The protocol does not require, so the suite does not check, that a
// cancellation completes (a provider may stay CANCELING, which the host
// records as unconfirmed), that an operation reports a terminal state
// once its deadline passed or its last attempt failed (only that its work
// stops), that a released result is no longer served, or that a Start
// whose deadline already passed is refused. An input over the negotiated
// subject bound is not sent: the kit's default bound makes such an input
// too large for a test.
//
// Passing the suite shows protocol conformance of the provider under the
// tested case only. It does not make a provider supported, nor show that
// its evidence is correct for any real scanner or source.
package conformance
