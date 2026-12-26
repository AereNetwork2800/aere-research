# AIP-26: Post-Quantum Node Identity and a Hybrid RLPx Handshake

## Preamble

| Field | Value |
| --- | --- |
| AIP | 26 |
| Title | Post-Quantum Node Identity and a Hybrid RLPx Handshake |
| Type | Standards Track |
| Category | Networking (no consensus rule changes; no block height) |
| Status | Draft. Running on the public testnet (chain 28001) since December 26, 2026, in both clients; not on chain 2800. At the Created date it ran on no network |
| Created | 2026-12-17 |
| Requires | None. It follows the rule "hybrid before replacement, no downgrade" |

## 1. Abstract

Node-to-node transport on Aere (devp2p RLPx) authenticates peers and derives session keys from secp256k1 (ECIES and ECDH). The
content it carries is public (blocks, transactions, consensus messages that are themselves post-quantum signed since AIP-22), so a
quantum adversary gains no secret by recording it. What such an adversary gains is IDENTITY: with a node's secp256k1 key recovered
from its public enode, it can impersonate that node to its peers (eclipse, selective delay of consensus messages). It cannot forge a
block or a vote.

This AIP adds a second, post-quantum node identity (an ML-KEM-768 static key, FIPS 203) and carries a KEM-based mutual
authentication and key agreement (a Noise pqKK handshake) as the first messages of a capability `aerepq/1`, right after the RLPx
handshake and bound to it. The session keys are then derived from BOTH the classical
RLPx secret and the post-quantum secrets (hybrid). Peers that do not implement this AIP keep working unchanged; peers that do,
and that know each other's post-quantum identity, refuse any handshake without it.

## 2. What exists today (measured in the source of both clients, 17 Dec 2026)

- Besu: `ethereum/p2p/.../rlpx/handshake/ecies/` (`ECIESHandshaker`, `InitiatorHandshakeMessageV4`, `ResponderHandshakeMessageV4`).
  `InitiatorHandshakeMessageV4.decode` reads signature, public key and nonce from the auth list in lenient mode and does not require
  the list to end there; `ResponderHandshakeMessageV4.decode` reads the ephemeral key and the nonce the same way.
- Nethermind: `Nethermind.Network/Rlpx/Handshake/` (`AuthEip8MessageSerializer`, `AckEip8MessageSerializer`, `HandshakeService`).
  Both deserializers read the leading fields of the sequence and ignore the rest.
- Therefore (EIP-8 forward compatibility, as implemented): extra elements appended to the auth and ack lists are ignored by
  current nodes of both clients.
- MEASURED on Besu (17 Dec 2026, T1, an unmodified Besu node of the public recipe, a minimal RLPx initiator written for the test,
  evidence `q1b-t1/rezultat-t1.txt`): an auth with extra list elements completes the handshake (ack, the peer's Hello, valid header
  and frame MACs); BUT any auth larger than one socket read (about 2,048 bytes on loopback; padding 1,700 passes, 1,800 does not) gets
  no ack and the connection hangs, with or without extra elements. Cause, in the source: `AbstractHandshakeHandler` is a
  `SimpleChannelInboundHandler<ByteBuf>` that does not accumulate bytes across reads, so the first part of a split handshake message is
  dropped ("waiting for more bytes"). EIP-8 allows auth messages up to 65,535 bytes. On the internet, with ~1,448-byte TCP segments,
  the practical limit can be lower. Nethermind accepts the same large auth (measured later, section 7, T1).
- Consequence for this AIP: the ML-KEM material (~3.4 KB) CANNOT travel inside auth/ack towards today's nodes. Section 5 moves the
  post-quantum exchange after the classical RLPx handshake.

## 3. Design principle: no new cryptography

Our own rule forbids a hand-written ML-KEM exchange. This AIP therefore
does not design a key exchange. It instantiates the KK pattern of Post-Quantum Noise (Angel, Dowling, Huelsing, Schwabe, Weber,
"Post Quantum Noise", ACM CCS 2022, pp. 97-109, doi:10.1145/3548606.3560577), the KEM-based form of Noise KK in which both static keys are known in advance, with ML-KEM-768
for both the static and the ephemeral KEM, binds it to the RLPx session through the Noise prologue, and mixes its output into the
classical RLPx secret with one keccak (section 5). The pattern's security analysis is the paper's; what this AIP must prove is that the
instantiation and the embedding in RLPx preserve it (section 8).

## 4. Post-quantum node identity

- Each node holds a 64-byte seed (hex, one file, mode 600; `aere.pq.rlpx.key` on Besu, `AERE_PQ_RLPX_KEY` on Nethermind) next to its
  secp256k1 node key, generated on the node and never printed (`q1b-proto/aerepq-cheie.mjs nou`). The ML-KEM-768 key pair is derived
  from it by FIPS 203 deterministic key generation (d || z = the seed), so both clients and the tool derive the same `ek` from the
  same file (measured: same pqid and ek in JavaScript and in Besu).
- The public identity is `pqid = SHA3-256("AERE-PQ-NODEID-1" || ek)` where `ek` is the 1184-byte encapsulation key. The enode URL is
  unchanged. pqKK needs the peer's full `ek` BEFORE the first message, so a pin is the full `ek`: one pins file per node
  (`aere.pq.rlpx.pins` / `AERE_PQ_RLPX_PINS`), one line per pinned peer, "<node id, 64 bytes hex> <ek, 1184 bytes hex>", `#` for
  comments; a node pinned twice, a wrong length or a bad line stops the node at startup (`AERE-PQ-RLPX-CONF`). `pqid` is the short
  fingerprint for display and comparison; the handshake does not send static keys at all.
  The pins file is read again while the node runs (24 Dec 2026): a thread of the node, not a network thread, looks at the file every
  two seconds and, when its bytes changed, replaces the pins as a whole and logs
  `AERE-PQ-RLPX: pins reloaded, N pinned peer(s) (were M)`. A file that cannot be read or does not parse changes nothing: the pins in
  force stay and one `AERE-PQ-RLPX-CONF-RELOAD` line says so. The startup rule is unchanged, and so is the node's own key, which is
  read once. A connection that is open keeps the pin it was opened with; only new connections see the new pins. A node started without
  a pins file never reads one, so a node that is to receive pins later is started with the path of an empty file. The file is strict
  US-ASCII in both clients.
- At startup the node writes its own `ek` next to the seed (`<seed file>.ek`, lowercase hex and a newline, the format of the key
  tool's public file): pins for the other nodes are built from these public files and the seed never leaves the host (it can be made
  on the host from 64 random bytes). A `.ek` file already there must be exactly this key, otherwise startup is refused (a public file
  left from an older seed would pin a wrong identity); a directory that cannot be written (a read-only mount) gets the key in one log
  line instead. Measured 17 Dec in both clients (lab: S1d on Besu, X1c across clients, K7-K8 on Nethermind) and on the rehearsal
  network on 25 Dec, where every node wrote its file. The read-only case was measured on 26 Dec against the fleet build, without a node:
  the key comes out in one log line, and it is the key the writable case puts in the file.
- The node prints its own `pqid` and the number of pinned peers at startup (one log line), so operators can pin it. Planned, NOT built:
  the `pqid` in an admin RPC, and an ENR key `aere-pq` (32 bytes) for discovery (the fleet runs with static peers; an ENR cannot hold
  the 1184-byte key itself).

## 5. Handshake (both sides know each other's pqid)

REVISED 17 Dec, twice. (1) After T1 (section 2) the exchange no longer rides in the auth/ack lists: Besu does not read an auth larger
than one socket read. (2) After checking the pattern (section 7), the exchange is a Noise pqKK handshake processed token by token as
Noise does it, not a one-shot combination of the three secrets.

Carrier: a capability `aerepq/1` offered in the p2p Hello. When BOTH Hellos offer it, the first two messages of the session are the
two pqKK messages below (framed messages of that capability); once they complete, both sides switch the frame keys to keys derived
from `k_pq` and the current RLPx secrets (a key update; the RLPx framing and MAC construction are unchanged). A peer that does not offer
it stays classical, exactly as today, so unmodified nodes of both clients are untouched. For a PINNED peer (section 6), a Hello without
`aerepq/1`, or a handshake that fails, ends the connection before any `eth` or `istanbul` message is processed. The two messages
travel inside the classical session, which a quantum adversary can read; their protection comes from the KEMs and the Noise state,
not from the channel.

Instantiation: protocol name `Noise_pqKK_MLKEM768_ChaChaPoly_SHA256` (ML-KEM-768 for the static and the ephemeral KEM; the name strings
are ours and are NOT checked against any other pqNoise implementation). Prologue: `"AERE-PQ-RLPX-1" || H(auth_bytes || ack_bytes)`, the
exact encrypted RLPx auth and ack packets as sent, so the PQ handshake is bound to this RLPx session in the place Noise provides for it.
Pre-messages: the initiator's static `ek_I`, then the responder's `ek_R` (each side takes the other's from its pin).

1. Message 1 (initiator -> responder), tokens `skem, e`, then the payload `pq-version = 1`:
   `skem`: `(ct_R, ss_R) = Encaps(ek_R)`; `ct_R` is sent through EncryptAndHash (no key yet, so in clear and hashed), then
   MixKeyAndHash(`ss_R`). `e`: a fresh ephemeral ML-KEM-768 pair; `ek_e` sent in clear and MixHash'd. The payload is encrypted
   under the key from `ss_R`, so only the holder of `dk_R` can read it: the responder refuses here on a wrong pin, a wrong prologue,
   a replaced `ct_R` or `ek_e`.
2. Message 2 (responder -> initiator), tokens `ekem, skem`, then the payload `pq-version = 1`:
   `ekem`: `(ct_e, ss_e) = Encaps(ek_e)`; `ct_e` in clear, MixHash, then MixKey(`ss_e`) (forward secrecy). `skem`:
   `(ct_I, ss_I) = Encaps(ek_I)`; `ct_I` through EncryptAndHash (now encrypted), then MixKeyAndHash(`ss_I`). The initiator refuses
   on a replaced `ct_e` or `ct_I`.
   The payload `pq-version = 1` is one byte, 0x01. A message is the plain concatenation of its token outputs and its encrypted
   payload, with no length prefix: message 1 is `ct_R || ek_e || enc(0x01)`, 2289 bytes; message 2 is `ct_e || enc(ct_I) || enc(0x01)`,
   2209 bytes.
3. Split: `k_pq` = the first key of Noise Split(); the final handshake hash `h` is the channel binding (reported in `admin_peers`).
   As in any Noise handshake, `k_pq` comes from the chaining key, i.e. from the three KEM secrets only; the prologue and every message
   enter `h`, which each AEAD uses as associated data, so a differing transcript makes the handshake FAIL (case N8) instead of giving
   another key (measured: correcting the prototype's prologue to `TAG || SHA-256(auth || ack)` changed `h` and both message hashes and
   left `k_pq` the same). `H` in the prologue is SHA-256, the hash of this protocol name. OPEN: also feed `h` into `shared-secret'`
   (`keccak256(shared-secret || k_pq || h)`), which costs nothing and makes the frame keys depend on the whole transcript directly
   rather than through the handshake's success; to be decided with the symbolic model (section 8). Form 2 (17 Dec, the per-direction
   keys below) changed the frame-key derivation without it, so adding `h` would be a second change, with its own vector.
   The RLPx `aes-secret` and `mac-secret` are then derived from `shared-secret' = keccak256(shared-secret || k_pq)`, as "New secrets" below
   says, with one AES key per direction (form 2).
4. Key confirmation: message 2's payload confirms the responder to the initiator; the initiator is confirmed to the responder by the
   first RLPx frame under the new keys (as in Noise KK). A failure in either direction drops the connection before any subprotocol message.

Ordering and the key switch (added 17 Dec after reading Besu's framing code; "the first two messages" alone left a race):
- `aerepq/1` has four message codes: 0 = message 1, 1 = message 2, 2 = `switch` (empty), 3 = `skip` (empty). They are allotted like any
  capability: shared capabilities sorted by name, so when `aerepq/1` is shared it takes the first codes after the p2p range and `eth`,
  `istanbul` and `snap` move up by 4 on THAT connection only (both sides compute the same layout; a peer that does not share it sees no change).
  Read in both clients: Besu sorts the agreed capabilities (`CapabilityMultiplexer`, comparator, offsets from 16), Nethermind orders
  the protocols of the session alphabetically after p2p (`Session.cs`, `OrderBy` on the protocol code). Besu MEASURED 17 Dec on its own
  `CapabilityMultiplexer` with the fleet's subprotocols offered in scrambled order (`q1b-java/MuxProba.java`): `aerepq` 0..3 go out as
  0x10..0x13, `eth` 0 as 0x14, `istanbul` 0 as 0x14 + 17, `snap` 0 as 0x14 + 17 + 22, and 0x12 comes back as (`aerepq`, 2); control: when
  the peer does not offer `aerepq/1`, `eth` 0 is 0x10. Nethermind: read, not measured.
  A limit of the Nethermind draft, stated so it is not forgotten: its decode-loop hook recognises the `aerepq` codes as 0x10..0x13
  because no capability the fleet uses sorts before `aerepq` (the shared set is `aerepq`, `eth`, `istanbul`, `snap`). A capability whose
  name sorts first would move `aerepq` up on both sides and the hook would no longer see it (the connection would then fail closed: the
  hook refuses a subprotocol message before the switch). Before such a capability is offered, the hook must take the offset from the
  peer's Hello (it already parses the capability list) instead of the constant.
- After the Hellos, a node that shares `aerepq/1` with the peer sends no subprotocol message other than `aerepq` until its egress has
  switched, and treats any subprotocol message other than `aerepq` received before its ingress has switched as a protocol breach
  (disconnect). p2p messages (ping, pong, disconnect) are allowed throughout.
- pqKK needs the peer's static key BEFORE message 1, so the exchange runs only between two nodes that pin each other. Right after the
  Hellos, a side that has no pin for the peer sends `skip` and treats the connection as classical (`pq: false`); a side that DOES pin
  the peer refuses a `skip` (section 6). Without `skip` (the first draft), two sides that share the capability but lack a pin would
  wait for each other forever. A side that sent `skip` ignores any `aerepq` message it receives afterwards. A side without a pin
  that receives an `aerepq` message before it has started (in Nethermind the Hello handling, which starts the link, runs on another
  thread than the frame decoder) sends its `skip` right then, once, and goes classical; found by the Nethermind hook test H4, where
  without this rule that side would run pqKK with no peer key and fail.
- No `aerepq` message is sent before the peer's Hello has been received (and our own Hello is always the first message we send).
  This is what lets a client whose Hello handling runs on another thread than its frame decoder (Nethermind) answer message 1 straight
  from the decoder: message 1 was sent only after the peer had our Hello, so nothing of ours can be overtaken. A receiver learns whether
  `aerepq/1` is agreed, and whether data is Snappy-compressed, from the peer's Hello as it passes through its own decoder.
- Initiator: send message 1; on reading message 2, finish the handshake, switch INGRESS, send `switch` under the old keys, switch
  EGRESS. Responder: on reading message 1, send message 2, switch EGRESS; on reading `switch`, switch INGRESS. Each side therefore
  switches each direction at a frame boundary the other side has marked, so p2p frames sent while the handshake is in flight are
  never read under the wrong keys. A switch is made synchronously in the decode loop, before the next frame is decoded.
- New secrets: the classical `ephemeral-shared-secret` and nonces stay as today; `shared-secret' = keccak256(shared-secret || k_pq)`,
  `aes-secret' = keccak256(ephemeral-shared-secret || shared-secret')`, `mac-secret' = keccak256(ephemeral-shared-secret || aes-secret')`,
  and the egress / ingress MAC states are seeded exactly as in the RLPx handshake (`mac-secret' ^ nonce`, then the auth or ack bytes).
  FIXED in form 2 (17 Dec; found that morning in the draft's own code, not by a gate): form 1 said "exactly as today" and so kept
  RLPx's known two-time pad, upstream advisory GHSA-v5gq-r843-8f73 / CVE-2015-20112 (triaged by us as a property of the
  RLPx specification, confidentiality only, no upstream fix). Both directions used AES-CTR under the same `aes-secret` from a zero IV;
  after the switch both directions started again from counter 0 under the same `aes-secret'`, so the first frame each way shared a
  keystream and the XOR of the two ciphertexts was the XOR of the two plaintexts. Integrity was not affected (the MAC states are seeded
  per direction). aerepq/1 is a new transport between our clients only and both hold one AES engine PER DIRECTION after the switch, so
  the fix costs no framing change. Form 2: one key per direction, `aes-secret'_IR = keccak256(aes-secret' || 0x01)` for
  initiator-to-responder frames and `aes-secret'_RI = keccak256(aes-secret' || 0x02)` for the other way; the link gives each switch its
  direction's label (`initiator == egress ? 1 : 2`), nothing else in the API changes. Measured on 17 Dec: the prototype probe that XORs
  the first frame each way under equal plaintexts is RED on form 1 and GREEN on form 2, and a plant of the same key is RED; the vector
  `vector-aerepq-sensuri-2.json` (same `aes-secret'` as the rekey vector, both direction keys) is checked by Besu's key schedule
  (BouncyCastle, 6/6) and by the client 2 probes (K9; the link records the key given to each switch, egress A = ingress B and egress A
  != ingress A, L9). Both clients then ran their probes and the lab nodes on form 2 (section 7). Form 1 stays in our repository's
  history (the commit before form 2), so going back is one command.
  Bounded phase (checked 17 Dec against the other RLPx advisory in our triage, GHSA-6r9q-wjp4-34gh, ported by us: the aerepq/1
  handshake runs after the Hello and before the connection is handed to `eth`, so it is not in the pre-STATUS cache that port caps. Only
  a peer we pin can hold it open (without a pin we send `skip` and go classical at once). Besu already bounds it: NettyConnectionInitializer's
  TimeoutHandler drops a connection whose future is not done in 10 s, and the patched DeFramer completes that future only after the switch.
  Nethermind had no bound on the deferred `eth` / `istanbul` start; the integration now schedules a 10 s refusal on the P2P executor
  (AERE-PQ-RLPX-REFUSE "handshake not finished in 10 s"), released by the switch. Measured on 17 Dec (`q1b-nm/integrare/limita-10s/`):
  a real RLPx peer that the lab node pins, offers `aerepq/1` and then stays silent (answering pings) is disconnected at 10.1 s with
  "breach of protocol" and the refusal line in the node's log, and no `eth` message goes out before; an unpinned peer gets `skip` and
  `eth` within 0.1 s; and the same client built with the bound moved to 600 s (control) keeps the silent peer open for 30 s.
  Snappy compression, if agreed in the Hello, stays on. The handshaker keeps the classical values only until the switch, then erases them.
- Besu, where it goes (read, not built): `DeFramer` already changes the framer after the Hello (`framer.enableCompression()`); the
  switch is the same kind of change. `Framer` holds its ciphers and MAC states in final fields set from `HandshakeSecrets`, so it needs a
  replaceable key holder; `ECIESHandshaker` holds the values the new secrets are derived from. Two points read in `DeFramer.decode`:
  (1) it deframes every frame already in the buffer in one loop, and the messages reach the next handlers only after that loop, so the
  `aerepq` messages must be handled and the ingress switched INSIDE that loop (a downstream handler would switch too late, and a
  new-keyed frame read in the same TCP segment would fail its MAC); (2) the Hello branch ends with `connectFuture.complete(connection)`,
  which is what hands the connection to `eth` and `istanbul`; when `aerepq/1` is agreed, completing it after the switch (not at the
  Hello) is what keeps every subprotocol message under the new keys, with the keep-alive handlers already in place.
- Nethermind, where it goes (read, not built): the same shape. `NettyHandshakeHandler` builds `FrameCipher` and `FrameMacProcessor`
  from the handshake secrets (Rlpx/NettyHandshakeHandler.cs, about line 152); `ZeroFrameDecoder.Decode` authenticates and decrypts every
  buffered frame in one `while` loop and hands them on only afterwards, with the cipher and MAC processor in readonly fields; the Hello
  is handled in `P2PProtocolHandler.HandleHello`, and Snappy is switched on after it (`ProtocolsManager`, `session.EnableSnappy()`).
  So in both clients the receiving side either finishes the handshake step inside the frame loop or stops the loop at the marked
  frame and resumes it after the switch; handing the frame on and switching later would read the next frame with the wrong keys.
  Read further on 17 Dec: in Nethermind the `FrameCipher` and the `FrameMacProcessor` are each SHARED by the decoder and the encoder of
  a connection, and the cipher's two directions share one AES engine (and the MAC processor one MAC cipher); a switch of one direction
  must therefore give that direction its own engine, or it would silently re-key the other direction too. And the P2P handler runs in
  a separate executor group (`Pipeline.AddLast(_group, handler)`), so a switch made there is asynchronous to the decoder: one more
  reason for the switch to be made in the decoder loop.
- Framing of the `aerepq/1` messages: they are ordinary devp2p messages, so after a Hello with p2p version 5 their data is Snappy-
  compressed like that of every other message, and each is sent in ONE frame (version 5 has no chunking: Nethermind switches its
  splitter off with `DisableFraming` for such peers, Besu never chunks). A receiver that sees an `aerepq/1` message split over several
  frames refuses the connection: the message has to be complete inside the decode loop for the switch to happen there.

Sizes: message 1 is 1088 + 1184 + 1 + 16 = 2289 bytes, message 2 is 1088 + (1088 + 16) + 1 + 16 = 2209 bytes; once per connection,
inside RLPx frames (no read-size limit there).

The original in-auth form (three elements appended to auth, two to ack, one HKDF over `ss_R || ss_e || ss_I` with the transcript as info)
is kept only as history: it needs every node to buffer handshake messages across reads, and its one-shot key schedule is not the
analysed one. Its prototype and vector stay in `q1b-proto/aerepq-proto.mjs` and `vector-aerepq-1.json` for comparison.

## 6. Downgrade and policy

The classical RLPx session is ECIES / secp256k1, which a quantum adversary can open, so it can rewrite the Hello and remove
`aerepq/1` from the capability list. Opportunistic hybrid alone therefore protects nothing against the adversary it is meant for. Policy, per peer:
- if an `ek` is pinned for the peer (static nodes, validators, the operator's own fleet), a Hello without `aerepq/1`, a `skip`, or a
  pqKK handshake that fails (a wrong or replaced static key makes it fail, section 5), is REFUSED and logged (`AERE-PQ-RLPX-REFUSE`);
- otherwise (an unknown public peer) the classical handshake is accepted, as today, and the connection is marked classical in
  `admin_peers` (`pq: false`), so it can be counted and never confused with a post-quantum one.
- a validator refuses consensus (istanbul) traffic from a classical connection to another validator once the operator turns on
  `aere.pq.rlpx.requireForValidators` (a node option, not a consensus rule: nodes can be switched one by one). Noted 17 Dec: this may
  be unnecessary, because a validator that pins every other validator already refuses a classical connection to each of them (first
  bullet); it would only add something for a validator reached through a connection the operator did not pin. It stays open, not
  built, until the rollout shows whether such a path exists.

A consequence of the first rule, written down on 24 Dec 2026 because the first rollout order missed it: a pin is a requirement on the
pinning side only. If A pins B and B does not pin A, B does not hold A's `ek`, cannot run pqKK, sends `skip`, and A refuses the
connection (lab scenario S10). A pin must therefore exist on BOTH sides before the next new connection between the two nodes. With pins
read only at startup this could not be done without a window in which one side had restarted with the pin and the other had not; on a
set of validators that window can leave no group with a quorum. This is why the pins are read again without a restart (section 4).

The refusal of a PINNED peer is a disconnect with the subprotocol reason (0x10), not with "breach of protocol": a pinned peer is one of
the operator's own nodes, and Besu keeps a peer it disconnected for a breach on its denylist until it restarts (unless the peer is in
its static list), while Nethermind makes it wait 15 minutes. With the new reason the two connect by themselves as soon as the pins are
right on both sides (S10, S15). A peer that is not pinned and breaks the protocol is still disconnected for the breach.

Rollout order on a fleet (rewritten 24 Dec 2026; the order of 17 Dec put pins "pair by pair" with a restart per pin, which the
consequence above rules out):
1. the binary with `aerepq/1` on every node, with NO key: the capability is not offered, so every connection is exactly as today (lab
   scenario S6, and S4 for a keyed node meeting such a peer);
2. a key on every node, with the path of an EMPTY pins file: both sides offer `aerepq/1` and agree on `skip`, so every connection is
   classical by agreement and is counted as such (S3). The seed is made ON the host (64 random bytes) and never leaves it, the node
   writes its public `<seed>.ek` at startup, and the operator collects only those public files (checked against the pqid in the startup
   line). Each node logs that its pins file is read again;
3. the pins, once and with no restart: ONE file that lists every node of the set, the same bytes on every node of the set, written on
   all of them together. Each node logs `pins reloaded` within seconds (S9); open connections stay classical. The set is closed: a node
   listed in the file runs the binary, has a key and has the same file, otherwise the others refuse it;
4. the connections become post-quantum as they are made again: one restart per node, in series, each checked in the logs of both ends
   ("is post-quantum" with the same h, no `AERE-PQ-RLPX-REFUSE`) before the next (S14);
5. only then, if it is still needed, `requireForValidators`.
The set grows in the same way: a new file with the larger set, written on all its nodes together; post-quantum connections that are open
are not touched. The first set on a real network is two non-validator nodes that connect to each other, so the first post-quantum
connection outside a lab is made where a lost connection costs no vote.
The way back, at any point from step 3: the file without pins on EVERY node of the set, with no restart (S12). After step 3 every node is
pinned by all the others, so removing the key or the pins of ONE node no longer brings it back; it isolates it.
None of these steps changes consensus or needs a block height. The validators' own restart rules (two minutes and one anchor between
restarts) apply to steps 2 and 4.

## 7. Tests before any network

- T1: an auth and an ack with the appended elements are accepted by UNMODIFIED Besu and Nethermind nodes (backward compatibility,
  measured on a live connection, not read from code). Besu: MEASURED 17 Dec, elements yes, size no (section 2). Nethermind: to measure.
  For the revised carrier: an unmodified node of each client, offered a Hello with an unknown capability `aerepq/1`, keeps the session
  with its shared capabilities. Besu: MEASURED 17 Dec (`q1b-t1/rezultat-t1-capacitate.txt`): a Hello offering `aerepq/1` and `eth/68`
  gets the peer's `eth` Status as its second message, exactly as the control without `aerepq/1`; the negative control (a Hello offering
  ONLY `aerepq/1`, no shared capability) is closed right after the ack, so the test can see a refusal. Nethermind: MEASURED on 17 Dec on a lab node with validator 10's binary (the testnet Nethermind node had refused even the method
  control, because it filters repeated connections from one address; see the update below).
  READ 17 Dec (prediction, to be confirmed by `q1b-t1/t1-nm-lab.sh`): `P2PProtocolHandler.HandleHello` keeps every capability it does
  not support out of the agreed set with only a trace line, and disconnects only when NO capability is shared; its protocol handlers,
  and so its message offsets, are created for agreed capabilities only. So an unmodified Nethermind meeting `aerepq/1` next to `eth/68`
  should behave exactly as with `eth/68` alone, with `eth` at 0x10 on both sides.
- T1b (upstream, outside this AIP): the Besu handshake handler drops a handshake message split across reads; worth a report and a fix
  upstream (EIP-8 allows up to 65,535 bytes), with this test as the reproduction.
- T2: cross-client vectors: the same seeds give byte-identical pqKK messages, `k_pq` and `h` in both clients (the AIP-20 and AIP-21 practice).
- T2b: a third implementation written from this text and the Noise and RLPx specifications, sharing no code with either client or the
  prototype (ML-KEM-768 from OpenSSL 3.5, hashes from Python's hashlib, Keccak-256 from pycryptodome, ChaCha20-Poly1305 and AES-CTR from
  the cryptography package): measured 25 Dec 2026, it reproduces the handshake vector (both pqids, both message hashes, `h`, `k_pq`, with
  the responder decapsulating with its own key) and the frame-key vectors of form 2 (both direction keys, the MAC seeds, the first 64
  bytes of keystream each way); seven method controls, each a deliberate change of one rule, all fail as they should. It also showed two
  things this text did not say, now written in section 5 (the payload byte and the message layout). Still not done: a third
  implementation of the switch and of the framing.
- T3: negatives, each changing only the element it names (the 17 Sep lesson): wrong `ek_I`, wrong `ct_R`, stripped elements with a
  pinned peer, a replayed ack, a transcript bit flipped; each refused with its own reason, not just refused.
- T4: a repetition network with both clients, then the testnet, before 2800.
- Research prototype of the FIRST, superseded form (17 Dec, `q1b-proto/aerepq-proto.mjs`, NOT production code): ML-KEM-768
  (FIPS 203, @noble/post-quantum), the two flights, HKDF over the three shared secrets bound to the RLPx transcript, key confirmation.
  11 cases pass (honest session; replaced ct_R, ek_e, ct_I; wrong pin on either side; altered version; a transcript differing between
  the parties; the ephemeral secret structurally required), and the control without transcript binding fails exactly the transcript
  case. A deterministic vector (fixed seeds) is in `q1b-proto/vector-aerepq-1.json` as the first T2 reference.
- Pattern check (17 Dec): the token order is the pqKK pattern (pre-messages: both static KEM keys known; "-> skem, e" then
  "<- ekem, skem"), read in the clatter 2.2.0 implementation (src/handshakepattern.rs, noise_pqkk), NOT yet checked against the table
  of the paper itself. The per-token processing was read in the same implementation (src/handshakestate/pq.rs, symmetricstate.rs):
  skem = EncryptAndHash(ct) then MixKeyAndHash(ss); ekem = MixHash(ct) then MixKey(ss); e = MixHash(ek_e).
- Research prototype of the revised form (17 Dec, `q1b-proto/aerepq-noise.mjs`, NOT production code): the Noise symmetric state
  (SHA-256, HKDF as in the Noise spec, ChaCha20-Poly1305 from node), the pqKK messages and the RLPx transcript as prologue. 12 cases
  pass: honest session (same k_pq and h); replaced ct_R and replaced ek_e refused at the responder; replaced ct_e and altered ct_I
  refused at the initiator; a wrong pin on either side; a transcript differing between the parties (refused at the responder, by the
  prologue); an altered payload; a truncated message; forward secrecy structurally (with dk_R and dk_I but not dk_e, k_pq is not
  rebuilt); a deterministic vector. Two negative controls fail exactly their case: without the prologue (the differing transcript
  passes) and without MixKey(ss_e) (k_pq is rebuilt from the static keys alone). Vector: `q1b-proto/vector-aerepq-noise-1.json`.
  NOT MEASURED: interoperability with clatter or any other pqNoise implementation.
- The same handshake in Java on BouncyCastle (17 Dec, `q1b-java/AerePqNoise.java`, the library Besu already ships): from the same
  seeds it reproduces the JavaScript vector exactly (k_pq, h and the SHA-256 of both messages), with bcprov 1.80 and 1.83; a one-bit
  change in ct_R is refused at the responder, and a different static seed does not give the vector (control of the comparison). What
  this shows: two independent ML-KEM-768 implementations (noble, BouncyCastle) and two AEAD / HMAC stacks (OpenSSL via node, the JDK)
  agree on every byte. What it does not: the Noise state is written by us in both languages, so this is not yet T2b.
  The frame secrets in Java too (`q1b-java/AerePqRekey.java`, ECDH and keccak from BouncyCastle): EIP-8's aes-secret and mac-secret
  exactly, and the JavaScript vector after the switch; a one-bit change in k_pq does not give it.
- Besu's own `Framer`, changed (17 Dec, `q1b-java/petic-framer-pe-sens.py` + `FramerPqProba.java`, compiled from the lab's source in a
  separate folder, the lab untouched): ciphers and MAC states per direction, `switchIngress` / `switchEgress`. Without a switch it writes
  the same bytes as the unchanged class (F0, SHA-256 of three frames equal); with the rule, both ends read Status after the switch from
  one coalesced buffer (F1); switching after the loop fails on the MAC (F2); a switch requested inside a frame is refused (F3).
- Besu's own `ECIESHandshaker`, changed (17 Dec, `q1b-java/petic-ecies-pq.py` + `EciesPqProba.java`): it keeps the ephemeral ECDH
  secret until the switch and gives `pqSecrets(k_pq)`, `pqTranscriptHash()` and `pqForget()`. A real ECIES handshake between two of
  its instances, then pqKK with the prologue from `pqTranscriptHash()`, then the changed Framers switched to `pqSecrets`: both ends
  get the same transcript hash and the same k_pq, frames pass in both directions after the switch, a one-bit different k_pq at the
  receiver fails on the MAC, the classical secrets do not read a new frame, and `pqSecrets` is refused after `pqForget`. 7 cases.
- The `aerepq/1` state machine as one class (17 Dec, `q1b-java/AerePqLink.java` + `LinkProba.java`), driven the way DeFramer would drive
  it (aerepq messages inside the frame loop, the rest handed on after it), over the real changed ECIESHandshaker and Framer, with p2p
  pings in flight: 301 runs (all at once and 300 random cuts) end with both sides done, the same h and Status read both ways; a wrong pin
  is refused; with no pins on either side both go classical through `skip`, and with a pin on one side only, that side refuses the
  `skip` (cases L6-L8, added with `skip`); message 2 altered BEFORE framing (so the RLPx MACs are valid, as an adversary who knows the classical keys would do) is
  refused by pqKK; `switch` before message 1 is refused; Status before the switch is a protocol breach. Control: a copy that switches the
  initiator's egress before sending `switch` fails all 301 runs on the MAC. L9 (added with the rule on an early `aerepq` message): a
  side without a pin that gets message 1 before it has started sends `skip` and goes classical, and the pinned side refuses the `skip`;
  a copy without the rule fails exactly L9 (pqKK run with no peer key), L1-L8 unchanged. 9 cases.
- The glue (17 Dec, `q1b-java/petic-deframer-pq.py`, `petic-ahh-pq.py`, `pachet/AerePqConfig.java`, `AerePqContext.java`): DeFramer starts
  the link at the Hello when `aerepq/1` is agreed and hands the connection on only when it is done, handles `aerepq` messages inside its
  frame loop and refuses any other subprotocol message before the switch; AbstractHandshakeHandler builds the per-connection context
  from `-Daere.pq.rlpx.key` (a 64-byte seed) and `-Daere.pq.rlpx.pins`; without the key everything is as today. All four changed
  classes and the `aerepq` package compile against the lab's built classes (plain javac).
  The glue RUNNING (17 Dec, `q1b-java/NettyPqProba.java`): two of Besu's own DeFramers, changed, each in a Netty EmbeddedChannel, after
  a real ECIES handshake, the Hellos and then every written frame moved across: with mutual pins both connections are handed on only
  after the switch and an `eth` message passes both ways; with a wrong pin B refuses and A, told by B's DISCONNECT, stops waiting;
  with no configuration the connection is handed on at the Hello exactly as today; a pinned peer that does not offer `aerepq/1` is
  refused. Control: a copy whose frame loop no longer handles `aerepq` messages fails the first two cases and passes the other two.
  The capability and the startup (17 Dec, `q1b-java/petic-runnerbuilder-pq.py`, `pachet/AerePqSubProtocol.java`,
  `AerePqProtocolManager.java`): RunnerBuilder reads the configuration at startup (an error stops the node) and, only with the key,
  adds the `aerepq/1` subprotocol (space 4) and a protocol manager that receives nothing, so the capability is in the Hello. It
  compiles against the lab's classes and its distribution.
  The key tool (`q1b-proto/aerepq-cheie.mjs`) writes the 64-byte seed to a file and never prints it, derives `ek` as FIPS 203
  deterministic key generation does, and writes the pin file; the `ek` and `pqid` it prints are the ones Besu derives from the same
  seed (`q1b-java/VerificaCheie.java`). It refuses to overwrite a seed, a duplicate node id and keys of the wrong length.
  errorprone with -Werror and Besu's own rules (`q1b-java/ruleaza-errorprone.sh`, the house tool `d620-errorprone-uscat.sh`, whose
  synthetic control class must fail and did): all 11 production sources pass, after the cryptography moved to BouncyCastle's
  lightweight API (SHA-256, HMAC, ChaCha20-Poly1305) and the configuration to Besu's SecureRandomProvider. The vector, ECIES, link and
  Netty checks were rerun after the change and give the same results.
  Nethermind (`q1b-nm/`, WRITTEN 17 Dec, built after 07:00Z): `petic-nm-rlpx.py` (per-direction keys in FrameCipher and
  FrameMacProcessor with an engine per direction, the ingress switch only between frames, a hook in the ZeroFrameDecoder loop, the
  egress switch in ZeroFrameEncoder, the ephemeral ECDH secret kept by SetSecrets, the LGPL-3.0 modification notice in each file;
  applied to copies of the six files and idempotent), `AerePqRekey.cs` (the same formula), and `NmProba.cs` (the JS rekey vector and
  EIP-8, then frames through the client's own encoder and decoder in EmbeddedChannels, including `switch` and the first new-keyed
  frame in one buffer, with its control), `AerePqLink.cs` (the state machine, ported) and `AerePqNmHook.cs` (reads the peer's Hello in
  the decoder, handles Snappy itself, writes frames ready for the encoder), with `LinkNm.cs` (L1-L8 as on Besu) and `HookNm.cs` (H1-H5,
  real RLP Hellos, the Hello and message 1 in one buffer with HandleHello run only after it) and two plants as negative controls.
  The Nethermind integration was WRITTEN first (`q1b-nm/integrare/`, 17 Dec; built the same morning, see the update below): the wiring in NettyHandshakeHandler
  (`AerePqNmWiring`), the HandleHello gate that holds `eth` / `istanbul` until the switch, the identity loaded at startup by
  ProtocolsManager with the capability only when a key is set, and the `aerepq` protocol handler that keeps the session's offsets aligned
  with Besu's (without it Nethermind would put `eth` at 0x10 while Besu puts it at 0x14). The patch applies to copies of the four files
  and is idempotent; it needs a full build of the client (the lab node step). The patch also places the seven new sources in the
  client (`Nethermind.Network/Rlpx`, namespace `Nethermind.Network.Rlpx`, since the client builds with its code-style rules enforced
  and warnings as errors), and both clients now log one line per connection, "session with <peer> is post-quantum (h <8 bytes>)" or
  "is classical", so a cross-client run can be judged from the two logs.
  UPDATE, 17 Dec morning (measured; the paragraph above was written before the build): the client 2 probes compiled after four probe
  fixes (none in the logic), the new type is `AerePqNoise` (the client's analyzer wants the file name to be the type name), and the
  whole client built with our six types and the AERE-PQ-RLPX literals in its DLL. Between real nodes: two Besu nodes, one of them
  unmodified as the fleet is today, 14/14; Besu with Nethermind 6/6, post-quantum in both directions with the same `h`. The first
  cross-client run was RED on X1 (Nethermind dials Besu) and found an ordering bug in the Nethermind integration: it starts `eth` from
  HandleMessage right after HandleHello, not from the notification the link holds back, so its Status left under the old keys before
  message 2 and Besu refused it, correctly ("code 20"); the starts now wait for the switch and an AddCapability before it is refused.
  The test with simulated Hellos could not see that order. Form 2 (s.5) then ran on both clients: Besu key schedule 6/6, link 9/9 with
  both controls, Netty 5/5, errorprone; client 2 30/30 with both controls, its code style; the lab 14/14 and cross-client 6/6 again.
  T1 on a lab node with validator 10's binary: Nethermind accepts the large auth (3754 bytes padded, 3901 with ML-KEM) that Besu drops,
  so the asymmetry is Besu's single-read handshake handler. The Nethermind 10 s bound is measured with a control (s.5). Not yet at that date: the
  symbolic model (an in-house one ran on 19 Dec, section 8), any implementation not written by us.
  Lab nodes, written and run on 17 Dec (14 of 14, update above): two real Besu nodes over TCP on 127.0.0.1 from the fleet distribution then running on mainnet with the nine
  patched classes and the aerepq package put into its jars (S1 mutual pins = post-quantum on both with the same h, S2 wrong pin =
  refusal, S3 keys without pins = classical by skip, S4 a patched peer without options = connected with no aerepq at all, S5 such a
  peer pinned = refusal, S6 no AERE options = as today; S7 and S8 repeat S4 and S5 with the peer running the UNTOUCHED distribution then running on mainnet,
  as every fleet node does today; each node's startup pqid and the `admin_peers` field are checked too), the full Nethermind client
  built with aerepq/1 in a private copy of its tree, and Besu <-> Nethermind in both directions (X1-X4, plus each client's startup pqid
  against the tool's, and a control that proves the two nodes spoke). All keys are test keys.
  NOT MEASURED: spotless (the house builds skip it). (Corrected 25 Dec: this line also listed a node started with the key, a real TCP
  socket, the Nethermind build and any cross-client exchange; all four were measured on 17 Dec, update above.)
  `admin_peers` on Besu, measured 17 Dec (`q1b-java/petic-admin-peers-pq.py`: absent without a key, present with a session, and the
  old constructor gives today's JSON) and present in the fleet build of 24 Dec: each connection records how its keys were
  agreed and `admin_peers[].network.aerePq` shows it ("post-quantum h <8 bytes>", "classical: no pin for this peer (skip)",
  "classical: the peer does not offer aerepq/1"), absent on a node without a key, so a node without the option answers exactly as today.
  It rides in the plain `NetworkResult` class, not in the generated `PeerResult`, so no annotation processing is needed. The Netty
  test (N5) and the lab nodes (S1c, S3b, S4b, S6b) check it against the logs. Nethermind, measured 17 Dec: the same field in
  its `NetworkInfo` (`WhenWritingNull`, so absent without a key), filled by `NetworkInfoBuilder` from `AerePqNmWiring.Descriere`, in the
  same words. The cross-client lab run cannot read it (the two lab nodes run different geneses on purpose, so they part at Status and
  `admin_peers` is empty by the time it is read); there the two log lines are the check, and the field itself is checked against the
  client's own serializer on the built lab DLL and an unpatched build (`q1b-nm/integrare/admin-nm/`: without a key
  the JSON is byte-identical to today's node). Besu has the same check (`q1b-java/ruleaza-admin.sh`, against the unpatched
  `NetworkResult`). NOT BUILT: `aere.pq.rlpx.requireForValidators`.
- Pins read again without a restart (24 Dec 2026), two real Besu nodes over TCP on 127.0.0.1, built from the fleet distribution with the
  patched classes in its jars, throwaway keys (`q1b-java/noduri-lab-2.sh`; run twice, 24 Dec 2026, 13 of 13 both times):
  S9 keyed nodes with empty pins files, connected classically, the full file written on both: both log `pins reloaded` within ten seconds
  with no new connection, the open connection stays, and after one restart it is post-quantum with the same h;
  S10 the file on one side only: the open connection stays; after a restart the pinning side refuses the other's `skip`; once the file
  reaches the other side, with no restart, they connect by themselves, post-quantum (61 s, the client's own redial interval);
  S11 a file that does not parse on a running node: one `AERE-PQ-RLPX-CONF-RELOAD` line in seven seconds of looks, the pins in force stay;
  S12 the way back: the file without pins on both, no restart; each logs `0 pinned peer(s)`, the open post-quantum connection stays, a
  connection made again is classical;
  S13 a peer running the untouched distribution: the log line "is classical (the peer does not offer aerepq/1)";
  S15 the refusing side does not have the peer in its static list: refused, then connected post-quantum once the file is right, with no
  restart on either side.
  S14, the whole rollout order on four real Besu validators (QBFT, quorum 3, one-second blocks, four-second rounds;
  `q1b-java/noduri-lab-4.sh`, 24 Dec 2026, 8 of 8): the binary with no key (no aerepq line in any log); a key and an empty pins file with
  one restart per node (three classical connections on each); ONE file written on all four with no restart (in force on all within ten
  seconds, every connection stays, thirty blocks with no lost round); one restart per node (each comes back with three post-quantum
  connections in six to nine seconds; at the end all six connections are post-quantum, seen from both ends, no refusal); the way back
  with the empty file on all, no restart (no lost round), and a restarted node connects classically. The only blocks with a round above
  zero are the ones made while a node was restarting.
  The control is the order this document gave on 17 Dec: pins on two of the four and a restart of those two leave two groups of two, and
  the chain STOPS (no block in 25 seconds). Once the file reaches the other two, with no restart, it starts again by itself (12 s).
  Client 2, 39 cases (K10-K18 are the reload) with seven planted mutants, each caught by the cases that name its rule. The same 26 pins
  files judged by both clients: the same verdict on all of them (comments, CRLF, tabs, wrong lengths, a node pinned twice, a byte that
  is not ASCII, control characters).
  MEASURED 25 Dec on the rehearsal network 28099 (two validators on the Besu-derived client and one on client 2, with the consensus
  rules chain 2800 runs today): the same pins file written on all three nodes, with no restart, is in force on all three within one
  second, and the next 40 blocks lose no round; after one restart each, every pair of nodes links post-quantum, with the same h at both
  ends and no refusal; 90 seconds of transfers over those links (5,415 transactions) give the same block hashes on all three nodes, with
  every validator proposing and no round lost; a killed node of either client links post-quantum again; a node restarted without its key
  is refused by the nodes that pin it while the other two keep the chain going, and links by itself once the key is back; the way back
  (an empty file on all three, no restart) leaves the open connections as they are, and a restarted node links classically.
  MEASURED 26 Dec on the public testnet (chain 28001: four validators on the Besu-derived client, one on client 2, and one read node):
  each node got its key in one restart with an empty pins file, and all its links stayed classical, with no refusal; the same five-pin
  file, written on the five validators at once with no restart, was in force on all five within two seconds; after one more restart
  each, all 10 pairs of validators link post-quantum, with no refusal on any node, every validator proposing and the block time as
  before (300 blocks in 176 seconds, 177 before); the read node, which has a key and is pinned by no one, stays linked classically; a
  node started from the public recipe, with no key at all, keeps following the chain.
  The unit tests of the reload in Besu (`AerePqConfigReloadTest`, 9 tests) and of the link (`AerePqLinkTest`, 14 tests) ran and passed in
  the regression of the build of 24 Dec.
  NOT MEASURED yet: the reload of the pins file while a transaction load is running (the load above came after the reload), and a
  one-sided pin across the two clients, in both directions.
- The new frame secrets (17 Dec, `q1b-proto/aerepq-rekey.mjs`): the classical derivation is checked first against the public EIP-8
  test vector (the ephemeral keys and nonces of nodes A and B give exactly EIP-8's aes-secret and mac-secret), then the switch: both
  ends reach the same new secrets, which differ from the classical ones and change with a single bit of k_pq; each direction's MAC
  state is the same at both ends and differs between directions. 7 cases pass; the negative control that ignores k_pq fails exactly the
  two cases that need it. Vector: `q1b-proto/vector-aerepq-rekey-1.json` (auth and ack there are test bytes, not EIP-8's packets).
  NOT MEASURED: EIP-8's ingress-mac("foo") check, which needs the Ack2 bytes.
- The order of the switch (17 Dec, `q1b-proto/aerepq-comutare.mjs`): two RLPx ends in memory with the frame format of rlpx.md, the
  Hellos, the three `aerepq` messages, a p2p ping in flight and `eth` Status, delivered one byte at a time, all at once, and in 300
  random cuts. The rule above works on every cut. Two wrong forms fail where expected: switching the ingress in a handler after the
  frame loop works one byte at a time but fails on the MAC when message 2 and the first new frame arrive together (so the "inside the
  loop" requirement is real, and small tests would not show it); without the `switch` message the initiator's in-flight ping is read
  under the new keys and fails on all 300 cuts. Measured with the control: these two failures happen even when the secrets do not
  change, because a switch restarts the CTR stream and the MAC state; the order matters for that reason alone. The frames are byte for
  byte those of the T1 initiator, which an unmodified Besu accepted on a live connection (case C8, with a control that changes one
  header byte). 8 cases pass.

## 8. What has been shown, and what has not

- That the embedding preserves the pqKK analysis: a symbolic model (Tamarin or ProVerif) of RLPx-with-pqKK, including the classical
  ECIES layer an adversary can open, with the properties: mutual authentication given either secure static KEM key or secure secp256k1
  key, forward secrecy of the session against later compromise of static keys, and no downgrade for pinned peers. Nobody outside
  the project has done or reviewed this yet; that is a stated limit of this draft.
  A first in-house ProVerif model, RUN on 19 Dec with ProVerif 2.05 (`q1b-proverif/`): every query of the base model and of both negative
  controls gave exactly the expected result, and key-compromise impersonation with the initiator's static key in the adversary's hands
  holds (secrecy and injective agreement). The same query with the responder's static key in the adversary's hands did not finish
  within the machine's memory and is NOT MEASURED. The model: the exact message steps of the reference implementation, ML-KEM with implicit rejection, the RLPx
  transcript chosen by the adversary on each side, two honest static keys in both roles. Queries: key secrecy, forward secrecy after
  both static keys leak, injective mutual agreement on (identities, RLPx transcript, h, key), key-compromise impersonation in both
  directions, and two negative controls that must fail exactly where the prototype's plantations fail (no prologue: the RLPx binding;
  no MixKey on ekem: forward secrecy). It does not model KEM binding properties, ephemeral reuse or the classical ECIES layer as a
  separate secure channel (it treats that layer as fully adversarial, which covers the post-quantum claim but not the "either key
  secure" half of the first property).
- KEM binding: every static decapsulation key is kept as its 64-byte FIPS 203 seed (d || z) and expanded in the process that uses it;
  neither client reads an expanded key from outside. ML-KEM is HON-BIND and LEAK-BIND; its MAL-BIND gaps need a malformed private key,
  and ML-KEM with the private key serialized as a seed is both MAL-BIND-K-CT and MAL-BIND-K-PK (Connolly and Schmieg, "Misbinding
  KEMs", NIST, February 2025, slides 20 and 23). Every public key and ciphertext is also absorbed into h, which authenticates every
  encrypted payload. The symbolic model above assumes an ideal KEM and does not cover binding.
- ML-KEM implementations: BouncyCastle on both clients (Java and .NET) at a version with ML-KEM-768; the native .NET API requires
  OpenSSL 3.5 and is not available with the OpenSSL 3.0.13 that Ubuntu 24.04 ships (measured 17 Dec).
- In the house, before any node of a public network gets a key (section 6, rollout step 2), in this order, each with its negative
  control: the frame and state tests of both clients (section 7), the two Besu lab nodes S1-S13 and S15 over TCP, the full Nethermind
  client built with aerepq/1, Besu <-> Nethermind in both directions (X1-X6), the rollout order on four validators (S14), then the repetition network 28099 with both clients and the
  fleet's options (a node with a key and pins among nodes without, and the reverse), then 28001. An interoperability check against an
  independent pqNoise implementation (clatter) needs its crates downloaded; that has not been done yet.

## 9. What this AIP does not do

- It does not make discovery (discv4/discv5, secp256k1-signed UDP packets) post-quantum; a quantum adversary can still poison
  discovery for nodes that rely on it. Validators on Aere use pinned static peers.
- It does not change any consensus rule, block format or account rule.
- It does not hide what is public: blocks, transactions and votes remain readable by anyone, by design.
