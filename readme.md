# BIP-XXXX: P2MR PQC Precommitment and Migration

```
BIP: XXXX
Layer: Consensus (soft fork)
Title: P2MR PQC Precommitment and Migration
Author: Daniel Buchner <danjbuchner@gmail.com>
Status: Draft
Type: Specification
Created: 2026-04-10
License: BSD-3-Clause
```

## Abstract

This document describes a complete quantum-safe migration construction for Bitcoin.
It combines P2MR, as proposed in BIP 360, with a precommitment construction for future post-quantum authorization using existing tapscript semantics from BIP 342.

The construction uses:

- one mandatory secp256k1 Schnorr signature slot, and
- one or more additional slots encoded as unknown tapscript public key types that commit to future post-quantum verification keys.

Under current consensus, these future-PQC slots are satisfied using non-empty dummy witness elements of the lengths defined below. P2MR and the PQC slot rules may activate at different times, and PQC verification semantics may be activated independently for each tag while preserving the original P2MR output and script.

P2MR and the PQC slot rules are part of this proposal, but their activation need not be simultaneous:

- P2MR outputs remove the Taproot key path and commit directly to a script-tree Merkle root.
- Precommitment slots are script leaves created in P2MR outputs.
- Each PQC tag may receive real verification semantics in a separate activation.
- Existing funds can be migrated into P2MR precommitment outputs without rewriting an existing output.

> NOTE: the author could have missed something that invalidates this idea, so be kind if he turns out to be retarded.

## Scope And Assumptions

This construction covers both P2MR output formation and future-PQC slot activation:

- P2MR, as proposed in [BIP 360](https://bips.xyz/360), is the required output form for new quantum-safe funds. P2MR commits to a 32-byte script-tree Merkle root and has no Taproot key path to expose.
- P2MR script leaves use leaf version `0xc0` for BIP 342 tapscript. Precommitment slots are therefore supported by P2MR from its activation onward.
- P2MR activation and PQC slot activation MAY occur at different times. PQC verification rules MUST be activated independently per tag or per scheme; partial activation of the declared tag set is supported.
- Implementations MUST NOT present a precommitment output as fully quantum safe while any PQC tag required by its policy remains unknown and accepts a non-empty witness under BIP 342.
- This document specifies candidate slot-key encodings for `SLH-DSA (SPHINCS+)` and `SHRINCS`. `ML-DSA`, `NTRU Prime`, and other larger key formats are out of scope.
- While a tag remains unknown, spends use a non-empty dummy witness for that tag, with lengths chosen as specified in [Dummy Witness Encoding](#dummy-witness-encoding).
- Once a tag is activated, full future-PQC signature material is validated from the annex or another activation-defined witness location, rather than from oversized current tapscript stack elements.

This document does not claim that P2MR alone provides resistance to short-exposure attacks. P2MR prevents the class of long-exposure attacks caused by exposed Taproot internal keys. Real PQC slot validation is required to protect a P2MR leaf during a quantum-capable mempool or short-exposure attack.

## Motivation

### Forward Commitment Without Immediate Key Migration

A useful intermediate property is the ability to create outputs today that already commit to a future post-quantum authorization structure, even if Bitcoin does not yet define that structure's validation rules.

BIP 342 provides one such hook:

- any non-zero-length public key whose length is not 32 bytes is an unknown tapscript public key type, and
- signature validation for unknown public key types is currently treated as successful when the provided signature element is non-empty.

This allows a script to commit today to future validation slots that can later become stricter under soft-forked rules.

### Candidate Slot-Key Families

This document currently defines two future-PQC slot-key families that fit the unknown-key construction used here.

`SLH-DSA (SPHINCS+)`

- `SLH-DSA-SHA2-128s`: 32-byte raw public key, 7856-byte signature
- `SLH-DSA-SHA2-192s`: 48-byte raw public key, 16224-byte signature
- `SLH-DSA-SHA2-256s`: 64-byte raw public key, 29792-byte signature

These are the standardized small-signature SHA2 parameter sets. They provide distinct NIST security categories while keeping the currently revealed public keys as small as possible. The corresponding `f` variants are not included because they do not improve current on-chain fit and would only increase the future signature transport burden.

`SHRINCS`

- `SHRINCS-L1`: 16-byte outer public key, 324-byte stateful-path signature for `q = 1`
- `SHRINCS-L3`: 24-byte outer public key, 660-byte stateful-path signature for `q = 1`
- `SHRINCS-L5`: 32-byte outer public key, with a correspondingly larger stateful-path signature under the same construction

These are candidate `SHRINCS` tags based on the compact outer public-key form described in the Delving Bitcoin proposal. They fit the same unknown-key precommitment pattern used here. An activation must define exact verification semantics for each tag it enables before that tag may be used for a quantum-safe spend; tags may be enabled independently.

For all of the families above, future activation must obtain the actual signature material from somewhere other than the current `sig` operand position.

## Definitions

- P2MR: Pay-to-Merkle-Root, the SegWit version 2 output construction defined by BIP 360 that commits to a script-tree Merkle root without a Taproot key path.
- Known key type: A 32-byte x-only public key interpreted as BIP 340 secp256k1 in tapscript.
- Unknown key type: Any non-zero-length public key whose length is not 32 bytes.
- Dummy slot witness: A non-empty witness element used today to satisfy an unknown key type.
- `SLH-DSA (SPHINCS+)` slot key: A tagged `SLH-DSA (SPHINCS+)` public key encoded so that it is an unknown tapscript public key type today.
- `SHRINCS` slot key: A tagged `SHRINCS` outer public key encoded so that it is an unknown tapscript public key type today.
- Activation: A soft-fork rule change that assigns real post-quantum verification semantics to one or more slot-key tags defined here. P2MR and different tags may activate at different times.

## Slot-Key Encodings

The following byte prefixes are candidate tags for this construction. They are chosen to avoid conflict with draft BIP 118's `0x01` prefix convention.

All slot-key encodings defined in this section are constructed so that they are:

- non-zero length,
- not 32 bytes, and therefore
- unknown tapscript public key types under current BIP 342 rules.

All of the resulting pushed elements also fit current consensus limits.

### `SLH-DSA (SPHINCS+)` Slot Keys

```text
slh-dsa-slot-key = slh-dsa-tag slh-dsa-pubkey

slh-dsa-tag    = %x10 / %x11 / %x12
%x10           = SLH-DSA-SHA2-128s
%x11           = SLH-DSA-SHA2-192s
%x12           = SLH-DSA-SHA2-256s

slh-dsa-pubkey = 32OCTET / 48OCTET / 64OCTET
```

Resulting `SLH-DSA (SPHINCS+)` slot-key sizes are:

- `0x10 || pk128`: 33 bytes
- `0x11 || pk192`: 49 bytes
- `0x12 || pk256`: 65 bytes

### `SHRINCS` Slot Keys

The `SHRINCS` tag values below follow the candidate outer-key sizes described in the Delving Bitcoin proposal.

For compatibility with the current precommitment pattern, an implementation can use a one-byte tag followed by the compact outer `SHRINCS` public key. The Delving Bitcoin proposal describes 16-byte outer keys at NIST level 1 and 24-byte outer keys at level 3; the 32-byte outer-key case shown below is a natural level-5 analogue and still needs a tag byte so the resulting pushed element is not interpreted as a 32-byte BIP 340 key.

```text
shrincs-slot-key = shrincs-tag shrincs-pubkey

shrincs-tag    = %x20 / %x21 / %x22
%x20           = SHRINCS-L1
%x21           = SHRINCS-L3
%x22           = SHRINCS-L5

shrincs-pubkey = 16OCTET / 24OCTET / 32OCTET
```

Resulting `SHRINCS` slot-key sizes are:

- `0x20 || pk_shr_l1`: 17 bytes
- `0x21 || pk_shr_l3`: 25 bytes
- `0x22 || pk_shr_l5`: 33 bytes

## Dummy Witness Encoding

Current tapscript consensus treats an unknown public key type as successful only when the provided signature element is non-empty.

Accordingly, pre-activation slot witnesses MUST be non-empty.

To satisfy the BIP 342 per-script sigops budget without adding unnecessary weight, each slot witness SHOULD be the minimum non-empty size that makes its slot self-fund the 50-byte sigops decrement once the script is revealed.

For the slot-key encodings defined here, the canonical dummy witnesses are:

- `%x10` (`SLH-DSA-SHA2-128s`, 33-byte slot key): 14-byte dummy witness
- `%x11` (`SLH-DSA-SHA2-192s`, 49-byte slot key): 1-byte dummy witness
- `%x12` (`SLH-DSA-SHA2-256s`, 65-byte slot key): 1-byte dummy witness
- `%x20` (`SHRINCS-L1`, 17-byte slot key): 30-byte dummy witness
- `%x21` (`SHRINCS-L3`, 25-byte slot key): 22-byte dummy witness
- `%x22` (`SHRINCS-L5`, 33-byte slot key): 14-byte dummy witness

A canonical encoding is all-zero bytes of the required length:

```text
dummy128 = 14 * %x00
dummy192 = 1  * %x00
dummy256 = 1  * %x00
dummy-shr-l1 = 30 * %x00
dummy-shr-l3 = 22 * %x00
dummy-shr-l5 = 14 * %x00
```

Rationale:

- each executed signature opcode with a non-empty signature consumes 50 sigops-budget units,
- the first real Schnorr signature is covered by tapscript's free 50-unit allowance,
- each additional slot should therefore contribute at least 50 bytes to the serialized witness,
- a slot contributes `len(dummy) + len(slot-key) + 3` witness bytes in this construction.

Thus `len(dummy) >= 47 - len(slot-key)`, which yields:

- `30` for a 17-byte slot key,
- `22` for a 25-byte slot key,
- `14` for a 33-byte slot key,
- `0` for a 49-byte slot key, rounded up to `1` because the witness must be non-empty,
- `-18` for a 65-byte slot key, also rounded up to `1` because the witness must be non-empty.

Implementations that prefer a uniform encoding MAY use the 30-byte dummy for all defined slot types.

## Script Construction

A canonical tapscript pattern is:

```text
<pk_ecc> OP_CHECKSIGVERIFY

0
<pk_pq_1> OP_CHECKSIGADD
<pk_pq_2> OP_CHECKSIGADD
...
<pk_pq_n> OP_CHECKSIGADD

<m> OP_NUMEQUAL
```

with witness stack:

```text
<w_n> ... <w_2> <w_1> <sig_ecc>
```

where:

- `<pk_ecc>` is a 32-byte x-only secp256k1 public key,
- each `<pk_pq_i>` is either an `SLH-DSA (SPHINCS+)` slot key or a `SHRINCS` slot key as defined above,
- under current consensus, each `<w_i>` is a non-empty dummy slot witness of the tag-appropriate length defined above; after activation, the tag's verification rules determine whether its witness and externally transported signature are valid,
- `<sig_ecc>` is a valid BIP 340 Schnorr signature for `<pk_ecc>`.

If all future-PQC slots are intended to become mandatory after activation, set `m = n`.

## P2MR Output And Migration Construction

This proposal defines P2MR as the output layer for every precommitment script.
Implementations MUST construct P2MR outputs according to BIP 360 and commit the precommitment tapscript pattern as a script leaf.

A canonical P2MR precommitment output has the following properties:

- witness version `2`;
- witness program equal to the 32-byte P2MR script-tree Merkle root;
- no internal public key and no Taproot key-path spend;
- at least one depth-one or deeper script leaf containing the precommitment construction;
- leaf version `0xc0` for the BIP 342 tapscript leaf;
- one or more slot-key encodings as defined in [Slot-Key Encodings](#slot-key-encodings).

The P2MR witness at the present stage consists of the normal initial stack elements, the revealed leaf script, and the P2MR control block.
The future-PQC slot witnesses are the dummy elements and secp256k1 witness described in [Script Construction](#script-construction).

### Migration Rules

Users and applications migrate funds by creating a transaction that spends an existing output and creates a P2MR precommitment output. This proposal does not and cannot rewrite or alter an existing output.

The migration transaction SHOULD:

1. spend the existing output under its existing authorization rules;
2. create at least one P2MR output with a precommitment leaf for each protected fund;
3. place all required change into P2MR outputs under the same policy;
4. include a classical fallback leaf only when explicit recovery or policy requirements demand it;
5. never allow a secp256k1-only key path or fallback branch to bypass a PQC slot once its tag is activated.

While a tag remains unknown, P2MR removes the Taproot key-path exposure problem but that tag remains a placeholder. A wallet MUST NOT describe an output as fully quantum safe while any PQC tag required by its policy remains unknown.

When a tag is activated, P2MR validation MUST execute that tag's PQC slot semantics in the same script leaf. For every activated tag:

- a valid signature succeeds and a non-empty invalid signature fails the script;
- a dummy or other bypass cannot satisfy that tag's slot; and
- any branch that authorizes the protected funds without satisfying that activated tag's slot is not permitted.

An output is fully quantum safe under this proposal only when it has no key path, every PQC tag required by its policy is activated and satisfied, and the migration transaction has committed every retained balance to the protected P2MR policy. A still-unknown tag continues to accept a non-empty witness under BIP 342 and does not provide post-quantum authorization.

### Depth-Zero Restriction

A depth-zero P2MR tree is not permitted to contain the precommitment construction defined here.
Implementations MUST use a depth-one or deeper script tree so that P2MR has at least one independently committed script path and does not rely on the depth-zero anyone-can-spend rule.

## Behavior Under Current Consensus

Under current BIP 342 rules:

- `<pk_ecc>` is a known key type, so `OP_CHECKSIGVERIFY` enforces a valid Schnorr signature.
- Each `<pk_pq_i>` is an unknown key type, so no actual signature verification is performed today.
- Each non-empty `<w_i>` is treated as a successful signature for `OP_CHECKSIGADD`, incrementing the accumulator by 1.

Therefore, when `m = n`, the script presently enforces:

- one real secp256k1 Schnorr signature, and
- `n` non-empty placeholder witnesses for the future-PQC slots.

An empty `<w_i>` does not increment the accumulator and therefore does not satisfy a mandatory slot.

The same threshold provides incremental activation. For each activated tag, ordinary known-key verification applies: a valid signature contributes 1, while a non-empty invalid signature fails the script. A still-unknown tag retains BIP 342 behavior, so any non-empty witness contributes 1. Thus, with `m = n`, every currently activated tag requires a real valid signature and cannot be satisfied by a dummy, while each still-unknown tag requires only a non-empty dummy witness.

## Future Activation Model

P2MR activation and PQC slot activation MAY be separate network upgrades and MAY occur at different times. PQC verification rules MUST be activated per tag or per scheme; partial activation of the declared tag set is supported. A tag not yet activated remains an unknown tapscript public key type and continues to follow existing BIP 342 rules, including success for a non-empty witness.

Each activation MUST define the enabled slot-key tags as real post-quantum public key types. It MUST NOT rely on enlarging the current tapscript stack-element limit for existing leaf-version `0xc0` scripts. It MUST validate the full future-PQC signature material from the annex or another explicitly defined witness location that is not the existing `sig` operand consumed by `OP_CHECKSIGADD`.

For an activated tag:

- the slot key revealed today remains unchanged,
- a valid signature causes its `OP_CHECKSIGADD` operation to succeed and contribute 1; a non-empty invalid signature fails the script,
- the full future-PQC signature bytes are supplied elsewhere by that tag's activation,
- the existing P2MR output and script do not need to be rewritten.
- For a tag that remains unknown, its `OP_CHECKSIGADD` operation retains existing BIP 342 behavior: any non-empty witness succeeds and contributes 1.
- P2MR already removes the Taproot key path, so PQC activation addresses short-exposure and post-quantum authorization without requiring an output rewrite.

For every future-PQC tag it activates, an activation MUST define:

- the exact public-key form committed in script,
- the exact signature encoding and where that signature material is transported,
- and the verification rules applied to that tag.

Different key families require scheme-specific verification details.
An activation implementation MUST publish the exact public-key form, signature encoding, witness location, signature-message construction, and verification rules for every tag it enables.
No tag may become active with only a placeholder or unconstrained verification rule. Tags not included in an activation remain unknown and retain their existing non-empty-witness success behavior.

## Security Model

This construction only claims the following:

- P2MR removes the Taproot key path and provides long-exposure resistance at the output layer.
- A P2MR script path commits to a future-PQC authorization structure; each still-unknown tag remains spendable with a non-empty dummy witness under BIP 342.
- For each activated tag, the same P2MR script path requires a valid `SLH-DSA (SPHINCS+)`, `SHRINCS`, or other explicitly defined post-quantum authorization, and a non-empty invalid signature fails the script.

A P2MR precommitment output is not safe to describe as fully quantum safe until every PQC tag required by its policy is activated and the corresponding signatures are required. The prohibition on dummy or bypass authorization applies to activated tags; still-unknown tags continue to accept non-empty witnesses until their own activation.

## Operational Notes

### Relay Policy

Although this construction is consensus-valid today, Bitcoin Core's default relay policy treats executed unknown tapscript public key types as non-standard.

That is a policy issue, not a consensus issue.

### P2MR Key-Path Disable

P2MR is part of this proposal, not an orthogonal or external assumption.
[BIP 360](https://bips.xyz/360) removes the Taproot key path and commits directly to the script-tree Merkle root.
Every P2MR precommitment output in this document inherits that property.

## Risks And Limitations

- P2MR and PQC tag activations may occur at different times; wallets and nodes must track activation status per tag or scheme.
- Implementations must define exact annex or witness transport and verification semantics for each PQC tag they activate.
- Funds moved before a tag's activation receive P2MR long-exposure protection but remain in placeholder-PQC state for that tag until activation.
- For each activated tag, an implementation must prevent a dummy or other bypass from satisfying that tag's slot. A still-unknown tag continues to accept a non-empty witness under BIP 342.

## Conclusion

Unknown tapscript public key types provide forward-compatibility slots for post-quantum authorization inside P2MR script leaves.

The resulting proposal is a complete migration path:

- P2MR removes the Taproot key path and protects the output against long-exposure key recovery;
- raw `SLH-DSA (SPHINCS+)` public keys fit today when tagged as unknown key types,
- compact outer `SHRINCS` public keys can also fit today when tagged as unknown key types,
- current spends can use non-empty dummy slot witnesses sized to satisfy the tapscript sigops budget,
- per-tag or per-scheme activation enables real `SLH-DSA (SPHINCS+)` or `SHRINCS` validation using annex-backed or otherwise relocated signature material, while unactivated tags retain current BIP 342 behavior;
- migration places existing funds into P2MR precommitment outputs without claiming that placeholder slots are already active PQC authorization.
