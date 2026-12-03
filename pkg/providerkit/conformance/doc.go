// Package conformance is the reusable conformance suite for remote
// reporting providers of the konstapel.provider.v1 protocol
// (add-external-assessment-providers task 6.1). A provider author runs it
// from their own module's tests against their provider endpoint; it imports
// only the public protocol types and kit, never Konstapel's internal
// packages.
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
// Passing the suite shows protocol conformance of the provider under the
// tested case only. It does not make a provider supported, nor show that
// its evidence is correct for any real scanner or source.
package conformance
