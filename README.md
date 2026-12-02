# KZG security

A checklist for auditing code that **implements or uses** KZG polynomial commitments: PLONK-style verifiers (Rust, Go, Solidity), EIP-4844 / EIP-7594 blob code, and KZG libraries.

## KZG in one paragraph

KZG lets a prover fix a polynomial `f` by publishing one curve point, the commitment `C = [f(τ)]₁`. Later, for any point `z`, the prover sends the value `y = f(z)` and one more point, the opening proof `π = [q(τ)]₁`, where `q(X) = (f(X) − y) / (X − z)`. The verifier checks the claim with two pairings:

```
e(C − y·[1]₁, [1]₂) = e(π, [τ]₂ − z·[1]₂)
```

KZG sits under most PLONK verifiers and under every Ethereum blob. The scheme itself is small and well understood. The bugs live in the code around it: the setup, the Fiat–Shamir transcript, the verifier equation, point decoding and batching. The 22 items below cover those parts, each with public findings where they exist.

The full explanation, built step by step from the factor theorem up, with a worked example and an interactive walkthrough of the verification equation: https://www.luk3.tech/blog/kzg-security-checklist

## Using it with an AI assistant

Paste this README and the verifier (or library) source into the assistant, then ask:

> Go through KZG-01 to KZG-22 one by one. For each item, quote the lines of the code that satisfy or violate it, or say "not applicable" with a reason. List violations first.

Treat the answers as leads to confirm by hand, not as findings.

## How to read an item

- **Check**: what must be true.
- **Why**: what breaks if it is not.
- **Look at**: where the bug usually hides.
- **Seen in**: public findings of this class.

Notation: `C = [f(τ)]₁` commitment, `z` evaluation point, `y = f(z)`, `π = [q(τ)]₁` opening proof, `v` same-point batching weight, `u` multi-point batching weight.

---

## A. Setup and SRS

### KZG-01: The SRS comes from a real multi-party ceremony
- **Check**: production uses an SRS from a public ceremony with many independent contributors (e.g. the Ethereum KZG ceremony, Perpetual Powers of Tau). No test/dev SRS, no SRS generated in a script, no `τ` anywhere in the code base.
- **Why**: anyone who knows `τ` can open any commitment to any value: `π = (C − y·[1]₁)·(τ − z)⁻¹`.
- **Look at**: SRS loading code, deployment scripts, `setup`/`ptau` files in the repo, constants in the verifier contract.

### KZG-02: The SRS structure is verified, and the file is pinned
- **Check**: after loading, the SRS is checked to be consecutive powers of one secret, `e([τ^(k+1)]₁, [1]₂) = e([τ^k]₁, [τ]₂)`, with `[τ]₂` consistent with `[τ]₁`. Alternatively, the file hash is pinned to the published ceremony output.
- **Why**: a malformed or swapped SRS silently breaks binding.
- **Look at**: SRS deserialisation, the place where the SRS path or URL is configured.

### KZG-03: Degree bounds are enforced
- **Check**: committing to a polynomial with more coefficients than the SRS has powers fails loudly. Nothing truncates silently. The verifier's degree assumptions (e.g. the PLONK quotient split into `t_lo`, `t_mid`, `t_hi`) match the SRS size.
- **Why**: truncation commits to a different polynomial than the one the protocol reasons about.
- **Look at**: `commit` / MSM wrappers, quotient splitting.

### KZG-04: One curve, one SRS, one encoding everywhere
- **Check**: prover, verifier and SRS use the same curve, generators and point encoding. Verifier-key and SRS points in a contract are constants that match the setup.
- **Why**: points from one curve or SRS mean nothing on another. Mismatches either break completeness or hide a substituted key.
- **Look at**: verifier-key generation, Solidity constants, endianness of encoded points.

## B. Fiat–Shamir transcript

### KZG-05: Every prover message is absorbed before the next challenge
- **Check**: every commitment, evaluation and proof the prover sends is hashed into the transcript before any challenge that comes after it. This includes "boring" commitments such as custom-gate selectors.
- **Why**: if a commitment is missing, the prover learns the challenge first and chooses that polynomial afterwards, so Schwartz–Zippel no longer applies.
- **Look at**: the transcript code and the order of `absorb` / `squeeze` calls, compared line by line with the paper.
- **Seen in**: Trail of Bits, *Frozen Heart* (2022), several PLONK implementations. OpenZeppelin, Linea PLONK verifier audit (2023): selector commitments missing from challenge computation. zkSecurity, PeerDAS KZG audit (2025), go-eth-kzg batch verifier challenge omitted the proofs (High).

### KZG-06: The transcript is bound to the statement
- **Check**: the transcript starts with a domain separator and a digest of the verifier key / SRS, and includes **all** public inputs.
- **Why**: otherwise a proof can be replayed for a different statement or the prover gets extra degrees of freedom.
- **Look at**: transcript initialisation, public-input hashing (including length).
- **Seen in**: Trail of Bits, *Frozen Heart* (2022).

### KZG-07: The final batching challenge comes after the opening proofs
- **Check**: when several points are opened together (PLONK opens at `ζ` and `ζω`), the challenge `u` that combines the two checks is derived from a transcript that already contains both opening proofs.
- **Why**: if `u` does not depend on `W₁, W₂`, the prover can open both polynomials to **arbitrary** values: with `d = (f₁ − y₁) + u·(f₂ − y₂)`, the polynomials `a = d/(z₂ − z₁)` and `b = −d/(u·(z₂ − z₁))` satisfy the combined check.
- **Look at**: the last few lines of the verifier: the `random` / `u` / `gamma_kzg` variable.
- **Seen in**: Ciobotaru, Peter, Velichkov, *The Last Challenge Attack* (ePrint 2024/398, found in an audit of the Linea PLONK verifier). gnark advisory GHSA-7p92-x423-vwj6 / GMS-2023-3425 (fixed in v0.9.1).

### KZG-08: Transcript encoding is canonical and length-prefixed
- **Check**: points and scalars are hashed in canonical encoding, integers in the width the spec says, and vectors with their lengths. Vector lengths are validated before hashing.
- **Why**: ambiguous encodings let different transcripts collide, or let values shift without changing the challenge.
- **Look at**: serialisation helpers used by the transcript.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): integers serialised as 16 instead of 8 bytes in the challenge (go-eth-kzg). FK20 verifier did not validate or individually hash evaluation lengths (rust-eth-kzg).

### KZG-09: Challenges are full-width and land outside the domain
- **Check**: challenges are reduced from enough hash output (e.g. 512 bits), never truncated to a few bytes. The evaluation point is not in the evaluation domain `H` (or that case is rejected).
- **Why**: short challenges can be brute-forced. At `z ∈ H` the vanishing polynomial is zero and the quotient check proves nothing.
- **Look at**: `hash_to_field`, `squeeze_challenge`, the division by `Z_H(z)`.

## C. Verifier equation

### KZG-10: Every scalar in the final equation is computed or opened
- **Check**: list every evaluation field in the proof struct. Each one is either computed by the verifier or covered by an opening proof against a commitment (from the proof or the verifier key).
- **Why**: an evaluation that is only absorbed into the transcript is still attacker-controlled. The prover solves for it after seeing the challenge.
- **Look at**: the proof struct vs. the list of polynomials in the batched opening.
- **Seen in**: OtterSec, dusk-plonk (2026): four selector evaluations were never checked against their commitments, enough to mint DUSK on a local testnet. Espresso Jellyfish (UltraPlonk): 9 of 15 Plookup evaluations used unbound.

### KZG-11: One source of truth per evaluation
- **Check**: the value `y` checked by KZG is the same variable that is used in the gate and permutation equations. There is no second copy, re-encoding or re-reading from calldata.
- **Why**: if the two diverge, the opening proves one value and the protocol uses another.
- **Look at**: assembly verifiers that read the same evaluation from different offsets.

### KZG-12: The verifier builds public points itself
- **Check**: `y·[1]₁`, `z·[1]₂` and folded commitments are computed by the verifier from scalars it trusts. The prover never supplies a point that stands in for a public value.
- **Why**: a prover-supplied "`[y]₁`" can be anything.
- **Look at**: the argument list of the pairing check.

### KZG-13: The pairing check really is a pairing check
- **Check**: the full Miller loop and final exponentiation are performed, or every prover-supplied hint used to shortcut them is fully validated. Fast paths cannot skip the guarantees of the slow path.
- **Why**: a weakly validated hint lets a prover make any pairing equation "hold", which forges KZG openings.
- **Look at**: custom pairing code in zkVM guests, precompile emulation, "optimised" verifiers.
- **Seen in**: zkSecurity, openvm-pairing (2026): the scaling-factor hint was only checked for non-zeroness. On BLS12-381 this allowed forged KZG openings.

## D. Points and scalars

### KZG-14: Points are on the curve and in the subgroup
- **Check**: every commitment and proof received from outside is decoded with on-curve and subgroup checks. On BLS12-381 G1 and on any G2 the cofactor is not 1, so subgroup checks matter.
- **Why**: small-subgroup and invalid-curve points break the security assumptions of the pairing check.
- **Look at**: `deserialize_*_unchecked`, raw coordinate parsing in Solidity, FFI boundaries.

### KZG-15: The point at infinity is handled on purpose
- **Check**: the identity is accepted only where the spec allows it (EIP-4844 does allow it as a commitment and proof), and it cannot corrupt batch operations such as batch normalisation or MSM.
- **Why**: a zero `Z` coordinate in a batch inversion zeroes the accumulator and corrupts every output.
- **Look at**: batch-affine conversion, MSM input filtering.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): blst `to_affine_row_wbits` failed on an infinity input (Medium).

### KZG-16: Scalars are canonical
- **Check**: field elements received from outside are rejected if they are not less than the modulus (EIP-4844 requires `z, y < BLS_MODULUS`). Scalars larger than the group order are handled correctly by scalar multiplication.
- **Why**: `x` and `x + p` alias to the same field element, so two different inputs give the same opening. Out-of-range scalars hit untested code paths.
- **Look at**: `from_bytes_mod_order` on untrusted input, bit-window scalar multiplication.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): blst gave incorrect results for scalars above the group order (Low).

## E. Batching

### KZG-17: The same-point batching weight comes after the evaluations
- **Check**: `v` in `g = f₁ + v·f₂ + v²·f₃ + …` is derived after all claimed evaluations are absorbed.
- **Why**: if the prover knows `v`, two false evaluations can cancel inside the batch: `e₂·v + e₃·v² = 0`.
- **Look at**: the order of `y` absorption vs. the `v` squeeze.

### KZG-18: Batch verification of many proofs uses fresh randomness
- **Check**: when many independent openings are verified with one pairing, each gets its own random weight derived from all of them (or from a CSPRNG on the verifier side), never weight 1 and never a predictable weight. Multi-point openings use distinct points.
- **Why**: with predictable weights, an invalid proof can be offset by another invalid proof in the same batch.
- **Look at**: `verify_*_batch` functions.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): the go-eth-kzg random combiner omitted the proofs.

## F. Zero knowledge

### KZG-19: Witness polynomials are blinded
- **Check**: polynomials that carry witness data get random blinding terms (in PLONK, `(b₁X + b₂)·Z_H(X)` and similar), with enough randomness for the number of points they are opened at. Commitments to low-entropy data are never published unblinded.
- **Why**: a KZG commitment is deterministic. A commitment to a small secret is inverted by trying every candidate, and each opening leaks one evaluation.
- **Look at**: the first prover round, the number of blinding scalars vs. the number of openings.

## G. Integration

### KZG-20: EIP-4844 point evaluation is used correctly
- **Check**: contracts using the point-evaluation precompile pass a commitment that matches the blob's versioned hash (`0x01 ‖ sha256(commitment)[1:]`), check that the call succeeded and check the returned constants. `z` and `y` are below `BLS_MODULUS`.
- **Why**: a proof against an unrelated commitment proves nothing about the blob.
- **Look at**: `staticcall` to address `0x0A`, how the versioned hash is obtained (`BLOBHASH`) and compared.

### KZG-21: API and FFI boundaries validate inputs
- **Check**: lengths, empty and nil inputs, and parameter relations (power-of-two domains, coset sizes) are validated in constructors and public functions.
- **Why**: unvalidated parameters silently break soundness or crash nodes.
- **Look at**: bindings (Go, Node.js, C#, Rust), constructors of verifier contexts.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): several nil/empty/short-input crashes and an FK20 constructor that did not enforce its parameter relations.

### KZG-22: Testing includes differential fuzzing and adversarial cases
- **Check**: implementations are fuzzed against each other and across internal code paths (single-point vs. precomputed vs. Pippenger MSM), and the test suite contains adversarial inputs (infinity, `p`, `p − 1`, out-of-domain and in-domain `z`, forged hints).
- **Why**: most implementation bugs in this area are edge cases that honest-path tests never reach.
- **Seen in**: zkSecurity, PeerDAS KZG audit (2025): the blst findings came from a differential fuzzer. Ethereum's `kzg-fuzz` compares c-kzg-4844 and go-kzg-4844.

---

## References

- Kate, Zaverucha, Goldberg, *Constant-Size Commitments to Polynomials and Their Applications* (Asiacrypt 2010): https://www.iacr.org/archive/asiacrypt2010/6477178/6477178.pdf
- Trail of Bits, *The Frozen Heart vulnerability in PlonK* (2022): https://blog.trailofbits.com/2022/04/18/the-frozen-heart-vulnerability-in-plonk/
- Ciobotaru, Peter, Velichkov, *The Last Challenge Attack on Fiat-Shamir in KZG-based SNARKs* (ePrint 2024/398): https://eprint.iacr.org/2024/398
- gnark advisory, *Plonk verifier KZG multi point verification*: https://github.com/advisories/GHSA-7p92-x423-vwj6
- OpenZeppelin, *Linea Verifier Audit* (2023): https://www.openzeppelin.com/news/linea-verifier-audit-1
- OtterSec, *Unverified evaluations in Dusk's PLONK* (2026): https://osec.io/blog/2026-04-30-unverified-evaluations-dusk-plonk/
- zkSecurity, *Audit of PeerDAS KZG libraries* (2025): https://reports.zksecurity.xyz/reports/ef-blst-kzg.md
- zkSecurity, *What AI found in OpenVM's zkVM* (2026): https://blog.zksecurity.xyz/posts/openvm-bugs/
- Sigma Prime, *c-kzg & go-kzg security assessment* (2023): https://github.com/ethereum/c-kzg-4844/blob/main/audits/2023_sigp.pdf
- Nguyen, Ho, Biryukov, *Fiat-Shamir in the Wild* (ePrint 2024/1565): https://eprint.iacr.org/2024/1565
- EIP-4844, *Shard Blob Transactions*: https://eips.ethereum.org/EIPS/eip-4844

---

Author: [0xluk3](https://github.com/0xluk3) ([x.com/0xluk3](https://x.com/0xluk3), [luk3.tech](https://www.luk3.tech)). License: MIT.
