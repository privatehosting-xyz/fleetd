// Package proto is the wire protocol between fleetd (the daemon on a managed machine) and the Fleet
// server. Both ends import it, so the messages, the bytes that are signed and the checks made on
// them are written once.
//
// # Transport
//
// The daemon dials out to the server over a websocket on HTTPS (TLS checked against the usual
// public certificate authorities). Every websocket message is one JSON text message, a Message
// with a type and a body. Nothing listens on the managed machine.
//
// # Keys
//
// The server has an Ed25519 identity key. Its fingerprint (Fingerprint) is carried in the
// enrollment code, so a new machine knows which server it is joining before it sends anything that
// matters. Each machine has its own Ed25519 machine key, made on the machine during enrollment; the
// server pins its public key. The private keys never leave the side that made them.
//
// # Signatures
//
// Every signature is Ed25519 over SigningInput: a fixed prefix, a purpose word naming what is being
// signed, and the canonical JSON (Canonical) of a struct that holds everything the signature
// vouches for. The verifier rebuilds that struct from the values it is about to act on and checks
// the signature over that, never over bytes as received, so what is checked is what is used. A
// signature made for one purpose is never valid for another.
//
// # Enrollment (path PathEnroll)
//
//  1. daemon -> server  EnrollHello      protocol version, fresh nonce, daemon version and platform
//  2. server -> daemon  EnrollChallenge  fresh nonce, identity public key, identity signature
//  3. daemon            checks the identity key against the fingerprint in the code; stops if not
//  4. daemon -> server  EnrollRequest    code id, machine public key, first facts, code-key signature of the exchange
//     under a key derived from the code secret, machine signature
//  5. server -> daemon  Enrolled         machine id, name, class and role (assigned by Fleet), identity signature
//
// # Session (path PathConnect)
//
//  1. daemon -> server  Hello      protocol, machine id, fresh nonce, version, platform, actions
//  2. server -> daemon  Challenge  fresh nonce
//  3. daemon -> server  Proof      machine signature over hello and the server nonce
//  4. server -> daemon  Welcome    session id and heartbeat interval, identity signature over all of it
//
// Instead of a Challenge or a Welcome the server may send Refused. A Refused signed by the identity
// key with reason ReasonRemoved tells the daemon its machine was removed; the daemon then stops for
// good. Any other refusal, or one whose signature does not check, is treated as a dropped
// connection.
//
// After the Welcome the server sends SignedCommand messages and the daemon answers each with a
// SignedResult. The daemon sends a Heartbeat every heartbeat interval and the server answers each
// with a HeartbeatAck. Either side may end the session with a Goodbye.
//
// An inference.chat command that is accepted is answered with an OK SignedResult, then
// InferenceDelta messages (TypeInferenceDelta) and one SignedInferenceDone (TypeInferenceDone)
// carrying the length and SHA-256 of all the deltas' text. The server may stop it with an
// InferenceCancel (TypeInferenceCancel). The daemon writes results, recipe steps, heartbeats and
// dones ahead of waiting deltas. See docs/inference.md.
//
// # Replay and ordering
//
// A command names the machine and the session it is for and carries an expiry. A read-only command
// (Seq 0) is valid only in the session it names, so a recorded one cannot be played back on a later
// connection. A command that changes the machine (recipe.apply, Seq above 0) is also bound to its
// session and expiry, and its Seq must be above the last one the daemon accepted (and at most
// 2^20 above it); the daemon stores it once the recipe's owner signature has checked and keeps
// that number on disk, so a recorded apply cannot run twice. While an apply runs the daemon sends a
// SignedRecipeStep (TypeRecipeStep) for each step, then the SignedResult. See docs/recipes.md.
package proto
