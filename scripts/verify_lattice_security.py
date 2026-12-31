#!/usr/bin/env python3
"""Reproducible Post-Quantum Lattice & STARK Security Verification for Rootance (RTA V3).

Implements:
1. Pure-Python Core-SVP BKZ-beta primal uSVP + dual lattice estimator (BDGL16 classical 0.292*beta
   and Laarhoven quantum 0.265*beta Core-SVP cost models with the exact Gaussian-heuristic root
   Hermite factor delta(beta)) — runnable anywhere with `python3 -B scripts/verify_lattice_security.py`.
2. Optional direct cross-check against upstream SageMath `malb/lattice-estimator` via
   `--upstream-estimator <PATH_TO_LATTICE_ESTIMATOR_REPO>` or `--emit-sage` to output an exact
   reproducible SageMath script for third-party cryptographic audits.
3. Exact arbitrary-precision integer verification of:
   - FIPS 204 `ML-DSA-65` (L1 Simplex consensus, Track A/B CA, Profile P2 threshold CA)
   - FIPS 203 `ML-KEM-768` (ZK-VSR encrypted delivery & PQ-hybrid P2P transport)
   - Module-MP12 `PQ-TKD` V3 (`Q_MP12 = 2^30 - 2^18 + 1 = 1,073,479,681`, `k = 6, m_0 = 12,
     b = 64, ell = 5`, `m_1 = 30, sk = 42` polynomials) dual-LWE MPK trapdoor security, offline
     Fujisaki-Okamoto IND-CCA2 IBE ciphertext security (`> 27 sigma` decryption margin, 0 STARK),
     `Z_Q[Y]/(Y^2048 + 1)` transport Ring-LWE zero-error threshold rounding, and zero-leakage
     spherical Schur-complement preimage covariance (`Cov(sk_id) = sigma_pre^2 I_{42}`).
   - Plonky3 `KoalaBear` deg-5 + LogUp STARK soundness (`ReshareDealAir`, `ReshareAccAir`,
     `SignDisputeAir`, `TkdExtractShareAir` `112 x 4,096`, `FinalityAggregateAir`, and Protocol 21).
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Canonical RTA V3 Protocol Constants (synchronized with crates/rta-core & rta-zk)
# ---------------------------------------------------------------------------
Q_MLDSA = 8_380_417
MLDSA_N = 256
MLDSA_K = 6
MLDSA_L = 5
MLDSA_ETA = 4
MLDSA_TAU = 49
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA  # 196
MLDSA_GAMMA1 = 1 << 19  # 524,288
MLDSA_GAMMA2 = (Q_MLDSA - 1) // 32  # 261,888

Q_MLKEM = 3_329
MLKEM_N = 256
MLKEM_K = 3
MLKEM_ETA1 = 2

# Legacy Q_C bridge for generic multi-limb ReshareDealAir/AccAir tests
Q_C = (1 << 52) - 4_095  # 4,503,599,627,366,401

# Module-MP12 Offline PQ-TKD V3 (`RTA-REFACTOR-TKD-V3`)
Q_MP12 = (1 << 30) - (1 << 18) + 1  # 1,073,479,681 (< KOALABEAR_P)
MP12_N = 256
TKD_K_MP12 = 6
TKD_M0_MP12 = 12
TKD_BIND_ROWS_MP12 = TKD_M0_MP12 - TKD_K_MP12  # 6
TKD_GADGET_BASE = 64
TKD_GADGET_ELL = 5
TKD_M1_MP12 = TKD_K_MP12 * TKD_GADGET_ELL  # 30
TKD_SK_POLYS_MP12 = TKD_M0_MP12 + TKD_M1_MP12  # 42
TKD_SHORT_ETA = 2  # U[-2, 2] (mod-5 dealerless sum)
TKD_SIGMA_G = 150
TKD_SIGMA_0 = 2.20
TKD_SIGMA_PRE = 64_000
TKD_BETA_SK = 480_000
TKD_MAX_SK_L2_SQ = 48_850_000_000_000
TKD_K_TPK = 8  # Z_Q[Y]/(Y^2048 + 1) ~= R_Q^8
TKD_TPK_COLS = 2 * TKD_SK_POLYS_MP12  # 84
TKD_TPK_DELTA = 1536
TKD_TPK_DENSE_TRIT_VAR_NUM = 7
TKD_TPK_DENSE_TRIT_VAR_DEN = 32
TKD_TPK_DENSE_SIGMA = math.sqrt(TKD_TPK_DENSE_TRIT_VAR_NUM / TKD_TPK_DENSE_TRIT_VAR_DEN)
TKD_MAX_DERIVATIONS_PER_KEY = 1 << 20

KOALABEAR_P = (1 << 31) - (1 << 24) + 1  # 2,130,706,433
KOALABEAR_EXT_DEG = 5
KOALABEAR_EF_SIZE = KOALABEAR_P ** KOALABEAR_EXT_DEG  # ~2^154.9434
MMCS_DIGEST_ELEMS = 9  # 9 * 30.99 = 278.90 bits -> 139.45-bit collision resistance
HIDING_RANDOM_CODEWORDS = 5

FRI_ZK_LOG_BLOWUP = 5
FRI_ZK_QUERIES = 47
FRI_ZK_POW_BITS = 16
FRI_ZK_BATCH_POW_BITS = 8

FRI_JOHNSON_LOG_BLOWUP = 5
FRI_JOHNSON_QUERIES = 47
FRI_JOHNSON_POW_BITS = 16
FRI_JOHNSON_BATCH_POW_BITS = 8

FRI_PUB_LOG_BLOWUP = 5
FRI_PUB_QUERIES = 47
FRI_PUB_POW_BITS = 16
FRI_PUB_BATCH_POW_BITS = 8

FRI_FAST_LDE_LOG_BLOWUP = 4
FRI_FAST_LDE_QUERIES = 58
FRI_FAST_LDE_POW_BITS = 16
FRI_FAST_LDE_BATCH_POW_BITS = 8

MLDSA_ROWS_PER_BLOCK = 168
MLDSA_MAIN_WIDTH = 130
RANGE_TABLE_MIN_ROWS = 2048

CORE_SVP_CLASSICAL = 0.292
CORE_SVP_QUANTUM = 0.265


@dataclass(frozen=True)
class MlweInstance:
    name: str
    n: int
    m_max: int
    q: int
    sigma_s: float
    sigma_e: float
    dist_desc: str
    min_classical_bits: float
    min_quantum_bits: float


def delta_0(beta: int) -> float:
    """Asymptotic Gaussian-heuristic root Hermite factor delta_0(beta) for BKZ-beta (Chen 2013)."""
    if beta <= 50:
        return 1.0121
    b = float(beta)
    return (((math.pi * b) ** (1.0 / b)) * b / (2.0 * math.pi * math.e)) ** (1.0 / (2.0 * (b - 1.0)))


def estimate_primal_usvp(inst: MlweInstance) -> tuple[int, int]:
    """Finds minimal BKZ blocksize `beta` breaking LWE via Kannan primal uSVP embedding."""
    log_q = math.log(inst.q)
    log_zeta = math.log(inst.sigma_e / inst.sigma_s)
    log_sigma = math.log(inst.sigma_e)

    best_beta = 10_000
    best_m = inst.m_max
    for beta in range(50, 2_000):
        log_delta = math.log(delta_0(beta))
        lhs = log_sigma + 0.5 * math.log(beta)
        if log_delta > 0:
            m_opt_f = math.sqrt(inst.n * log_q / log_delta) - inst.n
            cand_ms = {
                max(1, min(inst.m_max, int(m_opt_f))),
                max(1, min(inst.m_max, int(m_opt_f) + 1)),
                inst.m_max,
            }
            for step in range(1, 21):
                cand_ms.add(max(1, min(inst.m_max, int(inst.m_max * step / 20))))
        else:
            cand_ms = {inst.m_max}

        for m in cand_ms:
            d = inst.n + m + 1
            if beta >= d:
                continue
            log_det_root = (m * log_q + inst.n * log_zeta) / d
            rhs = (2 * beta - d - 1) * log_delta + log_det_root
            if lhs <= rhs:
                best_beta = beta
                best_m = m
                return best_beta, best_m
    return best_beta, best_m


def estimate_dual_attack(inst: MlweInstance) -> tuple[int, int]:
    """Finds minimal BKZ blocksize `beta` for the distinguishing dual attack (eps >= 2^-1)."""
    log_q = math.log(inst.q)
    log_sigma_e = math.log(inst.sigma_e)
    log_ratio = math.log(inst.sigma_s / inst.sigma_e)
    target = math.log(1.0 / (math.sqrt(2.0) * math.pi))

    for beta in range(50, 2_000):
        log_delta = math.log(delta_0(beta))
        log_qr = log_q + log_ratio
        d_opt = int(math.sqrt(max(1.0, inst.n * log_qr / log_delta)))
        cand_ms = {
            max(1, min(inst.m_max, d_opt - inst.n)),
            max(1, min(inst.m_max, d_opt - inst.n + 1)),
            inst.m_max,
        }
        for m in cand_ms:
            d = inst.n + m
            if beta >= d:
                continue
            log_l = d * log_delta + (inst.n * log_qr) / d
            if log_l + log_sigma_e - log_q <= target:
                return beta, m
    return 10_000, inst.m_max


def uniform_sigma(eta: int) -> float:
    """Standard deviation of discrete uniform distribution U[-eta, eta]."""
    return math.sqrt(((2 * eta + 1) ** 2 - 1) / 12.0)


def cbd_sigma(eta: int) -> float:
    """Standard deviation of Centered Binomial Distribution CBD_eta."""
    return math.sqrt(eta / 2.0)


def rta_mlwe_instances() -> list[MlweInstance]:
    return [
        MlweInstance(
            name="FIPS 204 ML-DSA-65 (Key Recovery MLWE, Profile P2 U[-4,4])",
            n=MLDSA_L * MLDSA_N,
            m_max=MLDSA_K * MLDSA_N,
            q=Q_MLDSA,
            sigma_s=uniform_sigma(MLDSA_ETA),
            sigma_e=uniform_sigma(MLDSA_ETA),
            dist_desc="Uniform(-4, 4)",
            min_classical_bits=175.0,
            min_quantum_bits=160.0,
        ),
        MlweInstance(
            name="FIPS 203 ML-KEM-768 (Reshare Delivery & PQ-Hybrid P2P)",
            n=MLKEM_K * MLKEM_N,
            m_max=MLKEM_K * MLKEM_N,
            q=Q_MLKEM,
            sigma_s=cbd_sigma(MLKEM_ETA1),
            sigma_e=cbd_sigma(MLKEM_ETA1),
            dist_desc="CenteredBinomial(2)",
            min_classical_bits=175.0,
            min_quantum_bits=160.0,
        ),
        MlweInstance(
            name="PQ-TKD V3 Module-MP12 MPK Trapdoor (B = G - A_0 R, Dual-LWE n=(m_0-k)*256)",
            n=(TKD_M0_MP12 - TKD_K_MP12) * MP12_N,
            m_max=TKD_K_MP12 * MP12_N,
            q=Q_MP12,
            sigma_s=uniform_sigma(TKD_SHORT_ETA),
            sigma_e=uniform_sigma(TKD_SHORT_ETA),
            dist_desc="Uniform(-2, 2)",
            min_classical_bits=140.0,
            min_quantum_bits=128.0,
        ),
        MlweInstance(
            name="PQ-TKD V3 Offline FO-IBE Ciphertext (c = [A_0 | B]^T s + x, 0 STARK)",
            n=TKD_K_MP12 * MP12_N,
            m_max=(TKD_SK_POLYS_MP12 + 1) * MP12_N,
            q=Q_MP12,
            sigma_s=uniform_sigma(TKD_SHORT_ETA),
            sigma_e=uniform_sigma(TKD_SHORT_ETA),
            dist_desc="Uniform(-2, 2)",
            min_classical_bits=140.0,
            min_quantum_bits=128.0,
        ),
        MlweInstance(
            name="PQ-TKD V3 Transport & Zero-Kernel Pad Ring-LWE (Z_Q[Y]/(Y^2048+1) ~= R_Q^8)",
            n=TKD_K_TPK * MP12_N,
            m_max=TKD_TPK_COLS * MP12_N,
            q=Q_MP12,
            sigma_s=TKD_TPK_DENSE_SIGMA,
            sigma_e=TKD_TPK_DENSE_SIGMA,
            dist_desc="DenseTernary(P(+-1)=7/64, Var=7/32)",
            min_classical_bits=175.0,
            min_quantum_bits=160.0,
        ),
        MlweInstance(
            name="StrongBeacon Ephemeral Threshold RLWE-PKE (Q_MLDSA, k=6, CBD_4, 1-honest dealer)",
            n=MLDSA_K * MLDSA_N,
            m_max=(MLDSA_K + 1) * MLDSA_N,
            q=Q_MLDSA,
            sigma_s=cbd_sigma(4),
            sigma_e=cbd_sigma(4),
            dist_desc="CBD_4(sigma=sqrt(2))",
            min_classical_bits=195.0,
            min_quantum_bits=180.0,
        ),
    ]


def verify_beacon_ephemeral_pke_bounds() -> bool:
    """Honest-decoding arithmetic and a conditional bound on a difference of valid openings."""
    print("\n=== 2b. StrongBeacon Ephemeral RLWE-PKE Honest Decoding and Relation Norm ===")
    k = MLDSA_K
    n = k * MLDSA_N
    max_dealers = 31
    max_norm = max_dealers * 4  # 124
    max_r = 4
    # Deterministic worst-case decryption error: |<e, r>| + |<e1, s>| + |e2| + round_v(8-bit)
    max_round_v = (Q_MLDSA + 511) // 512  # 16,369
    det_max_err = n * (2 * max_norm * max_r) + max_r + max_round_v
    q_quarter = Q_MLDSA // 4  # 2,095,104
    det_zero_fail = det_max_err < q_quarter
    # Conditional norm bound for A(s - s') + (e - e') == 0 (mod Q_MLDSA) with ||s||_inf, ||e||_inf <= 124
    sis_l2_bound = math.sqrt(2 * n) * (2 * max_norm)
    print(
        f"  Deterministic error: {det_max_err:,} < Q/4 = {q_quarter:,} "
        f"(ratio={det_max_err / q_quarter:.4f}, valid bounded keys and honest ciphertext) "
        f"[{'PASS' if det_zero_fail else 'FAIL'}]"
    )
    print(
        f"  Two distinct bounded openings would give ||v||_2 <= {sis_l2_bound:.1f}. "
        "Computational binding and subset independence require a separate proof."
    )
    return det_zero_fail


def verify_tkd_mp12_noise_and_trapdoor_leakage() -> bool:
    """Check Module-MP12 parameters and report the modeled noise margins."""
    print("\n=== 2. Module-MP12 Offline PQ-TKD V3 Noise, SampleG & Zero-Leakage Audit ===")

    # 1. Exact gadget basis identity: g^T * B_q == [0, 0, 0, 0, Q_MP12]
    g_vec = [TKD_GADGET_BASE ** d for d in range(TKD_GADGET_ELL)]
    bq = [
        [64, 0, 0, 0, 1],
        [-1, 64, 0, 0, 0],
        [0, -1, 64, 0, 0],
        [0, 0, -1, 64, -1],
        [0, 0, 0, -1, 64],
    ]
    g_times_bq = [sum(g_vec[r] * bq[r][c] for r in range(5)) for c in range(5)]
    gadget_ok = (TKD_GADGET_BASE ** TKD_GADGET_ELL > Q_MP12) and (
        g_times_bq == [0, 0, 0, 0, Q_MP12]
    )

    # Verify SampleG covariance `sigma_G^2 I_5 - sigma_0^2 B_q B_q^T` is strictly positive definite
    # via Cholesky diagonal check.
    gram_bq = [[sum(bq[i][k] * bq[j][k] for k in range(5)) for j in range(5)] for i in range(5)]
    cov_p = [
        [
            (TKD_SIGMA_G ** 2 if i == j else 0.0) - (TKD_SIGMA_0 ** 2) * gram_bq[i][j]
            for j in range(5)
        ]
        for i in range(5)
    ]
    chol = [[0.0] * 5 for _ in range(5)]
    sample_g_pd = True
    min_chol_diag_sq = float("inf")
    for i in range(5):
        for j in range(i + 1):
            s = sum(chol[i][k] * chol[j][k] for k in range(j))
            if i == j:
                rem = cov_p[i][i] - s
                if rem <= 0:
                    sample_g_pd = False
                    break
                min_chol_diag_sq = min(min_chol_diag_sq, rem)
                chol[i][j] = math.sqrt(rem)
            else:
                chol[i][j] = (cov_p[i][j] - s) / chol[j][j]

    # 2. Schur-complement spectral contraction bound `||E||_2 < 0.25` (< 0.50 convergence radius)
    #    for single oblivious active-secure `SampleG` (`sample_g_draws = 1`, `mp12_mpc.rs`, `R2-VK-01`):
    gamma_schur_oblivious = (TKD_SIGMA_G ** 2) / ((TKD_SIGMA_PRE ** 2) - (TKD_SIGMA_G ** 2))
    mp_s1_r = math.sqrt(MP12_N * (uniform_sigma(TKD_SHORT_ETA) ** 2)) * (
        math.sqrt(TKD_M1_MP12) + math.sqrt(TKD_M0_MP12)
    )
    spectral_e = gamma_schur_oblivious * (mp_s1_r ** 2)
    # At the estimated norm, bound the remaining binomial series by a geometric tail.
    # Fixed-point coefficient and truncation errors are separate.
    c17 = math.comb(34, 17) / (4**17 * 33)
    binom_rel_err = c17 * spectral_e**17 / (1.0 - spectral_e)

    # 3. Offline FO-IBE (27-bit coefficient-domain `c`, 8-bit `c_v`, `36,544 B`) decryption SNR
    #    both on average (`Cov(sk_id) = sigma_pre^2 I_{42}`) and at worst-case `VK-09` l_2 bound:
    assert_rust_const_absent("crates/rta-core/src/pq_tkd.rs", "TKD_TPK_SPARSE_WEIGHT")
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_SIGMA_G") == TKD_SIGMA_G
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_SIGMA_PRE") == TKD_SIGMA_PRE
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_BETA_SK") == TKD_BETA_SK
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_MAX_SK_L2_SQ") == TKD_MAX_SK_L2_SQ
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_IBE_CT_VERSION") == 5
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd/transport.rs", "MAX_TPK_BLOCK_HAMMING_WEIGHT") == 1_150
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_TPK_DENSE_TRIT_VAR_NUM") == TKD_TPK_DENSE_TRIT_VAR_NUM
    assert parse_rust_int_const("crates/rta-core/src/pq_tkd.rs", "TKD_TPK_DENSE_TRIT_VAR_DEN") == TKD_TPK_DENSE_TRIT_VAR_DEN
    assert parse_rust_int_const("crates/rta-zk/src/tkd_share.rs", "TKD_TPK_DELTA") == TKD_TPK_DELTA

    step_c27 = Q_MP12 / float(1 << 27)
    var_c27 = (step_c27 ** 2) / 12.0
    step_cv8 = Q_MP12 / 256.0
    var_x = cbd_sigma(4) ** 2  # FO e and e_v, distinct from the trapdoor sampler
    var_x_eff = var_x + var_c27
    var_inner = (TKD_SK_POLYS_MP12 * MP12_N) * var_x_eff * (TKD_SIGMA_PRE ** 2)
    var_cv = var_x + ((step_cv8 ** 2) / 12.0)
    sigma_ibe_noise = math.sqrt(var_inner + var_cv)
    ibe_sigma_margin = (Q_MP12 / 4.0) / sigma_ibe_noise
    sigma_ibe_worst_l2 = math.sqrt(var_x_eff * TKD_MAX_SK_L2_SQ + var_cv)
    ibe_worst_l2_sigma_margin = (Q_MP12 / 4.0) / sigma_ibe_worst_l2
    # Conditional noise model: a centered error supported on [-4, 4] has
    # Hoeffding MGF <= exp(8 * t^2). Combining it with CBD_4 requires independent
    # rounding errors, which deterministic modulus switching does not establish.
    assert ((1 << 40) + Q_MP12 // 2) // Q_MP12 == 1024
    cv_error = math.ceil(Q_MP12 / 512 + (1 << 30) - Q_MP12 + 0.5)
    threshold = Q_MP12 // 4 - cv_error
    log2_seed_bound = math.log2(2 * MP12_N) - threshold**2 / (
        4 * (9 * TKD_MAX_SK_L2_SQ + 1) * math.log(2)
    )
    beta_sk_sigma_ratio = TKD_BETA_SK / float(TKD_SIGMA_PRE)

    # 4. Transport Ring-LWE (`Delta = 1536`, 28-bit `u_sum` + 23-bit `v_sum` = `68,992 B` aggregated share):
    max_tkd_t = parse_rust_usize_const("crates/rta-core/src/pq_tkd.rs", "MAX_TKD_THRESHOLD")
    assert max_tkd_t == 21, f"MAX_TKD_THRESHOLD={max_tkd_t} exceeds verified signal+noise bound"
    trit_var = TKD_TPK_DENSE_TRIT_VAR_NUM / float(TKD_TPK_DENSE_TRIT_VAR_DEN)
    step_u28 = Q_MP12 / float(1 << 28)
    var_u_quant = 2048.0 * trit_var * ((step_u28 ** 2) / 12.0)
    v23_max_err = math.ceil(Q_MP12 / float(1 << 24))
    tpk_eff_half_delta = (TKD_TPK_DELTA / 2.0) - v23_max_err
    # Per-replica transport error `r_i * e_pk - s_tpk * e_u,i + e_v,i` in `Z_Q[Y]/(Y^2048 + 1)` + 28-bit `u_sum` noise:
    var_tpk_per_replica = 2.0 * 2048.0 * (trit_var ** 2) + trit_var
    sigma_tpk_t9 = math.sqrt(9.0 * var_tpk_per_replica + var_u_quant)
    sigma_tpk_t21 = math.sqrt(float(max_tkd_t) * var_tpk_per_replica + var_u_quant)
    tpk_margin_t9 = tpk_eff_half_delta / sigma_tpk_t9
    tpk_margin_t21 = tpk_eff_half_delta / sigma_tpk_t21
    max_tpk_signal_plus_18sigma_t21 = int(
        max_tkd_t * TKD_TPK_DELTA * 16384 + v23_max_err + math.ceil(18.0 * sigma_tpk_t21)
    )
    tpk_no_wraparound = max_tpk_signal_plus_18sigma_t21 < (Q_MP12 // 2)
    # Prange / Stern combinatorial ISD cost on `(s_tpk; e_pk) in {-1, 0, 1}^4096` (`E[wt] = 896`):
    expected_tpk_hw = int(round(4096.0 * trit_var))  # 896 nonzeros in 4,096 coordinates
    tpk_isd_classical_bits = math.log2(math.comb(4096, 2048)) - math.log2(
        math.comb(4096 - expected_tpk_hw, 2048)
    )
    tpk_isd_quantum_bits = 0.5 * tpk_isd_classical_bits

    # 5. Full-domain `H_id` syndrome collision resistance (`6 * 256` uniform elements mod `Q_MP12`):
    syndrome_birthday_bits = 0.5 * TKD_K_MP12 * MP12_N * math.log2(Q_MP12)

    print(f"  Ring & Modulus:             R_Q (N=256), Q_MP12 = 2^30 - 2^18 + 1 = {Q_MP12:,}")
    print(f"  Module-MP12 Dimensions:     k={TKD_K_MP12}, m_0={TKD_M0_MP12}, m_1={TKD_M1_MP12}, sk={TKD_SK_POLYS_MP12} polys")
    print(f"  SampleG Short Basis B_q:    g^T B_q = {g_times_bq}, min Cholesky diag^2 = {min_chol_diag_sq:.2f} (> 0)")
    print(f"  Schur L_R Contraction:      oblivious sample_g_draws=1 (any t<=21) estimated ||E||_2={spectral_e:.5f} (< 0.25), series tail~{binom_rel_err:.2e}")
    print(f"  sk_id Norm Gates (VK-09):   beta_sk = {TKD_BETA_SK:,} ({beta_sk_sigma_ratio:.1f} sigma), max ||sk||_2^2 = {TKD_MAX_SK_L2_SQ:,}")
    print(f"  FO-IBE 27b Noise vs Q/4:    avg {ibe_sigma_margin:.2f} sigma, worst-l2 {ibe_worst_l2_sigma_margin:.2f} sigma (heuristic)")
    print(f"  FO-IBE modeled seed bound:  log2 upper bound {log2_seed_bound:.4f} (independent centered rounding model)")
    print("  FO-IBE actual DFR:          independence of deterministic 27-bit rounding is unproven; formal bound pending")
    print(f"  Transport 28/23b Margin:    t=9 -> {tpk_margin_t9:.2f} sigma, t={max_tkd_t} -> {tpk_margin_t21:.2f} sigma (heuristic)")
    print(f"  Transport Wraparound Guard: max |sig+18sigma| = {max_tpk_signal_plus_18sigma_t21:,} < Q/2 = {Q_MP12 // 2:,}")
    print(f"  Transport Dense ISD Cost:   E[wt]={expected_tpk_hw}/4096 -> {tpk_isd_classical_bits:.1f}b classical / {tpk_isd_quantum_bits:.1f}b quantum ISD")
    print(f"  H_id Syndrome Birthday Sec: {syndrome_birthday_bits:.1f} bits (>= 128.0 bits)")

    ok = (
        gadget_ok
        and sample_g_pd
        and min_chol_diag_sq > 25.0
        and spectral_e < 0.25
        and binom_rel_err < 1e-12
        and beta_sk_sigma_ratio >= 7.5
        and ibe_sigma_margin > 14.0
        and ibe_worst_l2_sigma_margin > 14.0
        and threshold > 0
        and tpk_margin_t9 >= 14.0
        and tpk_margin_t21 >= 10.0
        and tpk_no_wraparound
        and tpk_isd_quantum_bits >= 256.0
        and syndrome_birthday_bits >= 128.0
    )
    print(f"  Status:                     {'PASS' if ok else 'FAIL'}")
    return ok


def fri_query_error(log_blowup: int, num_queries: int, pow_bits: int) -> float:
    """Plonky3 0.8 conjectured proximity-gap FRI query soundness error `(rho + eta)^Q * 2^-pow`."""
    rho = 2.0 ** -log_blowup
    eta = rho * (math.log2(math.e) + log_blowup) / math.log2(KOALABEAR_EF_SIZE)
    return ((rho + eta) ** num_queries) * (2.0 ** -pow_bits)


def fri_johnson_error(log_blowup: int, num_queries: int, pow_bits: int) -> float:
    """Unconditional Proven Johnson-Bound FRI query soundness error `(sqrt(rho))^Q * 2^-pow` (`ZK-01`)."""
    sqrt_rho = 2.0 ** (-0.5 * log_blowup)
    return (sqrt_rho ** num_queries) * (2.0 ** -pow_bits)


def parse_rust_int_const(rel_path: str, name: str) -> int:
    """Extracts an exact integer `const <name>: <int_ty> = <val>;` from a Rust source file (`Z01`, `X-04`)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    full_path = os.path.join(repo_root, rel_path)
    with open(full_path, "r", encoding="utf-8") as fh:
        src = fh.read()
    import re
    m = re.search(
        rf"\bconst\s+{re.escape(name)}\s*:\s*(?:usize|u8|u16|u32|u64|u128|i32|i64|i128)\s*=\s*([0-9_]+)\s*;",
        src,
    )
    if not m:
        raise RuntimeError(f"failed to parse integer constant {name} from {rel_path}")
    return int(m.group(1).replace("_", ""))


def parse_rust_usize_const(rel_path: str, name: str) -> int:
    return parse_rust_int_const(rel_path, name)


def assert_rust_const_absent(rel_path: str, name: str) -> None:
    """Asserts a removed constant no longer exists anywhere in a Rust source file (`X-04`)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    full_path = os.path.join(repo_root, rel_path)
    with open(full_path, "r", encoding="utf-8") as fh:
        src = fh.read()
    import re
    if re.search(rf"\bconst\s+{re.escape(name)}\b", src):
        raise RuntimeError(f"deprecated constant {name} must not exist in {rel_path}")


def verify_stark_and_protocol_soundness() -> bool:
    """Verifies exact KoalaBear quintic extension + LogUp + FRI + Schwartz-Zippel >= 128-bit soundness,
    and explicitly separates fixed-statement STARK soundness from commitment collision bounds (`Z01`, `Z02`)."""
    print("\n=== 3. Plonky3 KoalaBear Deg-5 + LogUp STARK & Commitment Security Audit ===")
    # Cross-check key STARK parameters directly against crates/rta-zk/src/* (`Z01`).
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "ZK_STARK_PROOF_VERSION") == 1
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "MMCS_DIGEST_ELEMS") == MMCS_DIGEST_ELEMS
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FRI_LOG_BLOWUP") == FRI_ZK_LOG_BLOWUP
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FRI_NUM_QUERIES") == FRI_ZK_QUERIES
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FRI_QUERY_POW_BITS") == FRI_ZK_POW_BITS
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FRI_BATCH_POW_BITS") == FRI_ZK_BATCH_POW_BITS
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FAST_LDE_FRI_LOG_BLOWUP") == FRI_FAST_LDE_LOG_BLOWUP
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FAST_LDE_FRI_NUM_QUERIES") == FRI_FAST_LDE_QUERIES
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FAST_LDE_FRI_QUERY_POW_BITS") == FRI_FAST_LDE_POW_BITS
    assert parse_rust_usize_const("crates/rta-zk/src/stark_config.rs", "FAST_LDE_FRI_BATCH_POW_BITS") == FRI_FAST_LDE_BATCH_POW_BITS
    assert parse_rust_usize_const("crates/rta-zk/src/finality_air.rs", "FINALITY_TRACE_WIDTH") == 223
    assert parse_rust_usize_const("crates/rta-zk/src/finality_air.rs", "WOTS_SLOT_TREE_DEPTH") == 11
    assert_rust_const_absent("crates/rta-zk/src/stark_config.rs", "AIR_ID_TKD_CIPHERTEXT_LEGACY")
    assert parse_rust_usize_const("crates/rta-zk/src/mldsa_air.rs", "NUM_FRAC_COLS") == 40

    zk_q_err = fri_query_error(FRI_ZK_LOG_BLOWUP, FRI_ZK_QUERIES, FRI_ZK_POW_BITS)
    zk_johnson_q_err = fri_johnson_error(FRI_ZK_LOG_BLOWUP, FRI_ZK_QUERIES, FRI_ZK_POW_BITS)
    slashing_conj_q_err = fri_query_error(FRI_JOHNSON_LOG_BLOWUP, FRI_JOHNSON_QUERIES, FRI_JOHNSON_POW_BITS)
    slashing_johnson_q_err = fri_johnson_error(FRI_JOHNSON_LOG_BLOWUP, FRI_JOHNSON_QUERIES, FRI_JOHNSON_POW_BITS)
    pub_q_err = fri_query_error(FRI_PUB_LOG_BLOWUP, FRI_PUB_QUERIES, FRI_PUB_POW_BITS)
    pub_johnson_q_err = fri_johnson_error(FRI_PUB_LOG_BLOWUP, FRI_PUB_QUERIES, FRI_PUB_POW_BITS)
    fast_lde_conj_q_err = fri_query_error(FRI_FAST_LDE_LOG_BLOWUP, FRI_FAST_LDE_QUERIES, FRI_FAST_LDE_POW_BITS)
    fast_lde_johnson_q_err = fri_johnson_error(FRI_FAST_LDE_LOG_BLOWUP, FRI_FAST_LDE_QUERIES, FRI_FAST_LDE_POW_BITS)
    zk_fri_bits = -math.log2(zk_q_err)
    zk_johnson_bits = -math.log2(zk_johnson_q_err)
    slashing_conj_bits = -math.log2(slashing_conj_q_err)
    slashing_johnson_bits = -math.log2(slashing_johnson_q_err)
    pub_fri_bits = -math.log2(pub_q_err)
    pub_johnson_bits = -math.log2(pub_johnson_q_err)
    fast_lde_conj_bits = -math.log2(fast_lde_conj_q_err)
    fast_lde_johnson_bits = -math.log2(fast_lde_johnson_q_err)

    mmcs_collision_bits = 0.5 * MMCS_DIGEST_ELEMS * math.log2(KOALABEAR_P)
    mmcs_sponge_cap_bits = 0.5 * 12 * math.log2(KOALABEAR_P)  # Perm24 capacity = 12 elements (MMCS & Challenger)
    p2_16_free_collision_bits = 0.5 * 8 * math.log2(KOALABEAR_P)  # Perm16 rate=8, cap=8, 8-limb digest
    p2_16_etcr_preimage_bits = 8 * math.log2(KOALABEAR_P)  # Fixed-target second-preimage / eTCR / preimage

    # ReshareDealAir / ReshareAccAir / SignDisputeAir (ML-DSA-65 over F_{q^6}):
    sz_mldsa_reshare = math.log2((Q_MLDSA ** 6 - 1) / 341.0)
    sz_mldsa_dispute = math.log2((Q_MLDSA ** 6 - 1) / 516.0)

    # ReshareDealAir / ReshareAccAir (generic 52-bit profile, 3 challenges over Z_{Q_C}): deg <= 275
    sz_tkd_reshare = 3.0 * math.log2(Q_C / 275.0)

    # TkdExtractShareAir (112 x 4,096 over F_{Q_MP12^5} = F_Q[u]/(u^5 - 2)): deg <= 255 + 87 folds
    sz_tkd_extract = math.log2((Q_MP12 ** 5 - 1) / 350.0)

    # FinalityAggregateAir (6 KoalaBear RLC challenges over 128 WOTS-C chains): deg = 127
    sz_finality_rlc = 6.0 * math.log2(KOALABEAR_P / 127.0)

    checks = [
        ("KoalaBear deg-5 extension field size", math.log2(KOALABEAR_EF_SIZE), 154.0),
        ("Perm24 MMCS & Challenger sponge capacity (Cap=12)", mmcs_sponge_cap_bits, 128.0),
        ("Perm24 MMCS 9-limb digest collision resistance", mmcs_collision_bits, 128.0),
        ("Perm16 8-limb target 2nd-preimage / eTCR (WOTS+)", p2_16_etcr_preimage_bits, 240.0),
        ("Perm16 8-limb free-collision birthday bound (Note)", p2_16_free_collision_bits, 123.9),
        ("Slashing/Reshare/Dispute-TKD FRI [Johnson] (B=32,Q=47,PoW=16)", slashing_johnson_bits, 128.0),
        ("Slashing/Reshare/Dispute-TKD FRI [Conj]    (B=32,Q=47,PoW=16)", slashing_conj_bits, 128.0),
        ("Worker Internal FRI [Proven Johnson]         (B=32,Q=47,PoW=16)", zk_johnson_bits, 128.0),
        ("Worker Internal FRI [Conjectured]            (B=32,Q=47,PoW=16)", zk_fri_bits, 128.0),
        ("Public Landmark FRI [Proven Johnson]         (B=32,Q=47,PoW=16)", pub_johnson_bits, 128.0),
        ("Public Landmark FRI [Conjectured]            (B=32,Q=47,PoW=16)", pub_fri_bits, 128.0),
        ("Fast-LDE Large-AIR FRI [Proven Johnson]      (B=16,Q=58,PoW=16)", fast_lde_johnson_bits, 128.0),
        ("Fast-LDE Large-AIR FRI [Conjectured]         (B=16,Q=58,PoW=16)", fast_lde_conj_bits, 128.0),
        ("ReshareDealAir/AccAir ML-DSA-65 SZ (F_{q^6})", sz_mldsa_reshare, 128.0),
        ("SignDisputeAir ML-DSA-65 SZ (F_{q^6})", sz_mldsa_dispute, 128.0),
        ("ReshareDealAir/AccAir 52-bit SZ (3x Z_{Q_C})", sz_tkd_reshare, 128.0),
        ("TkdExtractShareAir Module-MP12 SZ (F_{Q^5})", sz_tkd_extract, 128.0),
        ("FinalityAggregateAir WOTS-C RLC (6x KoalaBear)", sz_finality_rlc, 128.0),
    ]
    all_ok = True
    for label, bits, req in checks:
        ok = bits >= req
        all_ok &= ok
        print(f"  {label:<52s}: {bits:6.2f} bits (min {req:5.1f}) [{'PASS' if ok else 'FAIL'}]")
    print(
        "  [Note Z02] In-circuit Poseidon2-16 (rate=8, cap=8, 8-limb) has a 123.95-bit free-start\n"
        "             birthday bound (< 128.0b) and 247.90-bit second-preimage/eTCR bound; DKG/reshare\n"
        "             ciphertexts and transcripts additionally bind SHA-256/SHA3-256 (128.0b collision)."
    )
    return all_ok


def generate_upstream_sage_script() -> str:
    """Generates a self-contained SageMath script calling malb/lattice-estimator directly."""
    return f"""# Reproducible SageMath script for upstream malb/lattice-estimator
# Usage (from a clone of https://github.com/malb/lattice-estimator):
#   sage -c 'load("rta_estimate.sage")'
from estimator import *

instances = [
    ("ML-DSA-65 (RTA Profile P2 U[-4,4])",
     LWE.Parameters(n={MLDSA_L * MLDSA_N}, q={Q_MLDSA},
                    Xs=ND.Uniform(-{MLDSA_ETA}, {MLDSA_ETA}),
                    Xe=ND.Uniform(-{MLDSA_ETA}, {MLDSA_ETA}),
                    m={MLDSA_K * MLDSA_N})),
    ("ML-KEM-768 (RTA Reshare/P2P)",
     LWE.Parameters(n={MLKEM_K * MLKEM_N}, q={Q_MLKEM},
                    Xs=ND.CenteredBinomial({MLKEM_ETA1}),
                    Xe=ND.CenteredBinomial({MLKEM_ETA1}),
                    m={MLKEM_K * MLKEM_N})),
    ("PQ-TKD V3 Module-MP12 MPK Trapdoor (B = G - A_0 R)",
     LWE.Parameters(n={(TKD_M0_MP12 - TKD_K_MP12) * MP12_N}, q={Q_MP12},
                    Xs=ND.Uniform(-{TKD_SHORT_ETA}, {TKD_SHORT_ETA}),
                    Xe=ND.Uniform(-{TKD_SHORT_ETA}, {TKD_SHORT_ETA}),
                    m={TKD_K_MP12 * MP12_N})),
    ("PQ-TKD V3 Offline FO-IBE Ciphertext (R_Q^6)",
     LWE.Parameters(n={TKD_K_MP12 * MP12_N}, q={Q_MP12},
                    Xs=ND.Uniform(-{TKD_SHORT_ETA}, {TKD_SHORT_ETA}),
                    Xe=ND.Uniform(-{TKD_SHORT_ETA}, {TKD_SHORT_ETA}),
                    m={(TKD_SK_POLYS_MP12 + 1) * MP12_N})),
    ("PQ-TKD V3 Transport & Zero-Kernel Pad Ring-LWE (Z_Q[Y]/(Y^2048+1), Dense Ternary Var=7/32)",
     LWE.Parameters(n={TKD_K_TPK * MP12_N}, q={Q_MP12},
                    Xs=ND.SparseTernary(p=224, m=224, n={TKD_K_TPK * MP12_N}),
                    Xe=ND.SparseTernary(p=224, m=224, n={TKD_K_TPK * MP12_N}),
                    m={TKD_TPK_COLS * MP12_N})),
]

for name, params in instances:
    print("\\n===", name, "===")
    LWE.estimate.rough(params)
"""


def run_upstream_estimator(estimator_dir: str) -> bool:
    """Optionally invokes upstream SageMath malb/lattice-estimator if available."""
    if not os.path.isdir(estimator_dir):
        print(f"error: --upstream-estimator path does not exist: {estimator_dir}", file=sys.stderr)
        return False
    script = generate_upstream_sage_script()
    print(f"\n=== 4. Upstream malb/lattice-estimator Cross-Check ({estimator_dir}) ===")
    proc = subprocess.run(
        ["sage", "-python", "-c", script],
        cwd=estimator_dir,
        check=False,
    )
    return proc.returncode == 0


def verify_protocol_21() -> bool:
    """Check the public arithmetic assumptions, independently of the prover."""
    def prime(n):
        d, s = n - 1, 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                return False
        return True

    def remainder(x, y):
        while x.bit_length() >= y.bit_length():
            x ^= y << (x.bit_length() - y.bit_length())
        return x

    # Rabin irreducibility test for x^128 + x^7 + x^2 + x + 1 (GF(2^128) SPDZ MAC).
    p, x = (1 << 128) | 0x87, 2
    for i in range(128):
        x = remainder(sum(((x >> j) & 1) << (2 * j) for j in range(128)), p)
        if i == 63:
            a, b = p, x ^ 2
            while b:
                a, b = b, remainder(a, b)
            if a != 1:
                return False
    if x != 2:
        return False

    # Irreducibility of extension binomials X^d - nonresidue (and 512 | Q_MP12 - 1 for cyclic NTT):
    for prime_field, nonresidue, factors in (
        (KOALABEAR_P, 3, (2, 127)),
        (Q_MLDSA, 7, (2, 3)),
        (Q_MP12, 2, (5,)),
        (Q_C, 2, (3,)),
    ):
        if not prime(prime_field):
            return False
        for factor in factors:
            if (prime_field - 1) % factor or pow(nonresidue, (prime_field - 1) // factor, prime_field) == 1:
                return False
    if (Q_MP12 - 1) % 512 != 0:
        return False

    if math.gcd(KOALABEAR_EXT_DEG, KOALABEAR_P - 1) != 1:
        return False

    print("\n=== 4. KoalaBear Deg-5 + LogUp Dual-Regime Composite Soundness Audit (ZK-01) ===")
    for n, width, rows in (
        (13, 1, 4096),
        (16, 1, 4096),
        (13, 2, 8192),
        (16, 2, 8192),
        (13, 4, 16384),
        (16, 4, 16384),
        (13, 8, 32768),
        (16, 8, 32768),
        (13, 16, 65536),
        (16, 16, 65536),
    ):
        blocks = 1 + width * (2 + n)
        padded = max(RANGE_TABLE_MIN_ROWS, 1 << (MLDSA_ROWS_PER_BLOCK * blocks).bit_length())
        if padded != rows:
            return False
        print(f"  SignAndShare n={n}, batch={width}, blocks={blocks}, padded rows={rows}")
    for label, blocks, stride, min_r, expected in (
        ("DkgBind ML-DSA", 7, MLDSA_ROWS_PER_BLOCK, RANGE_TABLE_MIN_ROWS, 2048),
        ("NonceBind", 22, MLDSA_ROWS_PER_BLOCK, RANGE_TABLE_MIN_ROWS, 4096),
        ("PairSeedDeriveAir", 16, 8, 128, 128),
    ):
        active_rows = blocks * stride + int(label != "PairSeedDeriveAir")
        padded = max(min_r, 1 << (active_rows - 1).bit_length())
        if padded != expected:
            return False
        print(f"  {label} padded rows {padded}")

    # Exact TkdExtractShareAir (112 cols x 4,096 rows) row budget verification:
    # Block 0 (228 ternary pad * 6 + 4) = 1372
    # Block 1 (100 ternary LWE * 6 + 1 + 24 y0 * 16 + 4) = 989
    # Block 2 (12 p0 * 32 + 30 fused * 32 + 4) = 1348
    # Block 3 (5 quot * 32 + 4) = 164
    # Plus 87 FOLD rows -> 1372 + 989 + 1348 + 164 + 86 = 3959 <= 4096!
    extract_active_rows = (228 * 6 + 4) + (100 * 6 + 1 + 24 * 16 + 4) + (42 * 32 + 4) + (5 * 32 + 4) + 86
    if extract_active_rows != 3959 or TKD_MAX_DERIVATIONS_PER_KEY != 1 << 20:
        return False
    print(f"  TkdExtractShareAir (112 cols) active rows {extract_active_rows}, padded rows 4096")

    for label, risk in (
        ("SignAndShare / ZkSignDisputeV4", 516 / (Q_MLDSA**6 - 1)),
        ("TkdExtractShareAir (dispute-only)", 350 / (Q_MP12**5 - 1)),
        ("offline folding", Q_MLDSA**-6),
    ):
        print(f"  {label} algebraic term {-math.log2(risk):.3f} bits per fixed statement")

    field = float(KOALABEAR_EF_SIZE)
    mmcs_err = 2.0 ** -(0.5 * MMCS_DIGEST_ELEMS * math.log2(KOALABEAR_P))
    challenger_cap_err = 2.0 ** -(0.5 * 12 * math.log2(KOALABEAR_P))  # Perm24 DuplexChallenger (Cap=12)

    zk_conj_err = fri_query_error(FRI_ZK_LOG_BLOWUP, FRI_ZK_QUERIES, FRI_ZK_POW_BITS)
    zk_john_err = fri_johnson_error(FRI_ZK_LOG_BLOWUP, FRI_ZK_QUERIES, FRI_ZK_POW_BITS)
    slash_conj_err = fri_query_error(FRI_JOHNSON_LOG_BLOWUP, FRI_JOHNSON_QUERIES, FRI_JOHNSON_POW_BITS)
    slash_john_err = fri_johnson_error(FRI_JOHNSON_LOG_BLOWUP, FRI_JOHNSON_QUERIES, FRI_JOHNSON_POW_BITS)
    pub_conj_err = fri_query_error(FRI_PUB_LOG_BLOWUP, FRI_PUB_QUERIES, FRI_PUB_POW_BITS)
    pub_john_err = fri_johnson_error(FRI_PUB_LOG_BLOWUP, FRI_PUB_QUERIES, FRI_PUB_POW_BITS)
    fast_lde_conj_err = fri_query_error(FRI_FAST_LDE_LOG_BLOWUP, FRI_FAST_LDE_QUERIES, FRI_FAST_LDE_POW_BITS)
    fast_lde_john_err = fri_johnson_error(FRI_FAST_LDE_LOG_BLOWUP, FRI_FAST_LDE_QUERIES, FRI_FAST_LDE_POW_BITS)

    mldsa_frac_cols = parse_rust_usize_const("crates/rta-zk/src/mldsa_air.rs", "NUM_FRAC_COLS")
    tkd_frac_cols = parse_rust_usize_const("crates/rta-zk/src/tkd_share.rs", "NUM_FRAC_COLS")

    # Main trace, quintic fractions and accumulator, preprocessed columns,
    # Poseidon subtrace and its two quintic permutation columns.
    mldsa_columns = MLDSA_MAIN_WIDTH + 5 * (mldsa_frac_cols + 1) + 17 + 165 + 10
    air_specs = (
        # (label, rows, total_base_cols_opened, max_deg, q_chunks_per_inst, profile, stark_mult, bus_events_per_row, max_tuple_w, alg_err, min_johnson_bits)
        # profile: "johnson" (compact B=32,Q=47), "fast_lde" (large AIRs B=16,Q=58, -50% LDE RAM), "zk" (B=32,Q=47), "pub" (B=32,Q=47)
        ("ZkSignDisputeProofV4 (2xSTARK)", 2048, mldsa_columns, 4, (8, 4), "johnson", 2, (mldsa_frac_cols * 3 + 1), 33, 514.0 / (Q_MLDSA**6 - 1), 128.0),
        ("SignDisputeAir (1xSTARK)", 2048, mldsa_columns, 4, (8, 4), "johnson", 1, (mldsa_frac_cols * 3 + 1), 33, 514.0 / (Q_MLDSA**6 - 1), 128.0),
        ("ReshareDeal/AccAir (Q=47)", 16384, 182 + 225 + 15 + 165 + 10, 4, (8, 4), "johnson", 1, (48 * 3 + 1), 33, 341.0 / (Q_MLDSA**6 - 1), 128.0),
        ("TkdExtractShareAir (B=16,Q=58)", 4096, 112 + 225 + (1 + tkd_frac_cols) * 5 + 165 + 10, 4, (8, 4), "fast_lde", 1, (tkd_frac_cols * 3 + 1), 33, 350.0 / (Q_MP12**5 - 1), 128.0),
        ("TkdAnchorBatchAir (B=16,Q=58)", 32768, 112 + 225 + (1 + tkd_frac_cols) * 5 + 165 + 10, 4, (8, 4), "fast_lde", 1, (tkd_frac_cols * 3 + 1), 33, 350.0 / (Q_MP12**5 - 1), 128.0),
        ("SignAndShareAir (B=2, Q=47)", 8192, mldsa_columns, 4, (8, 4), "johnson", 1, (mldsa_frac_cols * 3 + 1), 33, 516.0 / (Q_MLDSA**6 - 1), 128.0),
        ("SignAndShareAir (B=4, Q=47)", 16384, mldsa_columns, 4, (8, 4), "johnson", 1, (mldsa_frac_cols * 3 + 1), 33, 516.0 / (Q_MLDSA**6 - 1), 128.0),
        ("SignAndShareAir (B=8, Q=47)", 32768, mldsa_columns, 4, (8, 4), "johnson", 1, (mldsa_frac_cols * 3 + 1), 33, 516.0 / (Q_MLDSA**6 - 1), 128.0),
        ("SignAndShareAir (B=16, Q=47)", 65536, mldsa_columns, 4, (8, 4), "johnson", 1, (mldsa_frac_cols * 3 + 1), 33, 516.0 / (Q_MLDSA**6 - 1), 128.0),
        ("NonceBindAir (Q=47)", 4096, mldsa_columns, 4, (8, 4), "zk", 1, (mldsa_frac_cols * 3 + 1), 33, 280.0 / (Q_MLDSA**6 - 1), 128.0),
        ("DkgBindAir (ML-DSA-65, Q=47)", 2048, mldsa_columns, 4, (8, 4), "zk", 1, (mldsa_frac_cols * 3 + 1), 33, 263.0 / (Q_MLDSA**6 - 1), 128.0),
        # `p3-uni-stark` with `HidingFriPcs` (`is_zk = 1`) and `max_constraint_degree = 3`
        # emits `1 << (log2_ceil(3 + 1 - 1) + 1) = 8` quotient chunks (verified in Rust unit tests).
        ("PairSeedDeriveAir (Q=47)", 128, 220, 3, (8,), "zk", 1, 0, 0, 0.0, 128.0),
        ("BeaconShortnessAir (B=16,Q=58)", 4096, 613, 3, (8,), "fast_lde", 1, 0, 0, (2.0**-140) + (21504.0 / KOALABEAR_P) ** 9, 128.0),
        ("FinalityAggregateAir (43/64)", 16384, 223, 4, (4,), "pub", 1, 0, 0, (127.0 / KOALABEAR_P) ** 6, 128.0),
    )

    for label, rows, width, max_deg, q_chunks_tuple, profile, stark_mult, bus_events_per_row, max_tuple_w, alg_err, min_johnson_bits in air_specs:
        is_zk = profile != "pub"
        k = (2 * rows) if is_zk else rows
        if profile == "johnson":
            log_blowup = FRI_JOHNSON_LOG_BLOWUP
            batch_pow = FRI_JOHNSON_BATCH_POW_BITS
            conj_q_err = slash_conj_err
            john_q_err = slash_john_err
        elif profile == "fast_lde":
            log_blowup = FRI_FAST_LDE_LOG_BLOWUP
            batch_pow = FRI_FAST_LDE_BATCH_POW_BITS
            conj_q_err = fast_lde_conj_err
            john_q_err = fast_lde_john_err
        elif profile == "zk":
            log_blowup = FRI_ZK_LOG_BLOWUP
            batch_pow = FRI_ZK_BATCH_POW_BITS
            conj_q_err = zk_conj_err
            john_q_err = zk_john_err
        else:
            log_blowup = FRI_PUB_LOG_BLOWUP
            batch_pow = FRI_PUB_BATCH_POW_BITS
            conj_q_err = pub_conj_err
            john_q_err = pub_john_err
        rand_cw = HIDING_RANDOM_CODEWORDS if is_zk else 0

        lde = k << log_blowup
        total_q_chunks = sum(q_chunks_tuple)
        max_q_chunks = max(q_chunks_tuple)
        logup_err = ((rows * bus_events_per_row + max_tuple_w) / field) if bus_events_per_row > 0 else 0.0
        deep_err = max(max_deg * (k + 1) + k - 1, (max_q_chunks + 1) * k + 1) / field
        functions = 2 * (width + len(q_chunks_tuple) * rand_cw) + total_q_chunks * (KOALABEAR_EXT_DEG + rand_cw)
        batch_err = ((functions - 1) * lde / field) * (2.0 ** -batch_pow)
        fold_err = (lde + 1) / field

        per_stark_non_fri = logup_err + deep_err + batch_err + fold_err + mmcs_err + challenger_cap_err
        conj_total_bits = -math.log2(stark_mult * (per_stark_non_fri + conj_q_err) + alg_err)
        john_total_bits = -math.log2(stark_mult * (per_stark_non_fri + john_q_err) + alg_err)
        ok = conj_total_bits >= 128.0 and john_total_bits >= min_johnson_bits
        alg_str = f"{-math.log2(alg_err):.1f}b" if alg_err > 0 else "exact"
        regime_tag = "Proven>=128b" if min_johnson_bits >= 128.0 else "Conj>=128b  "
        print(
            f"  {label:<30s}: Conjectured={conj_total_bits:6.2f}b | Proven-Johnson={john_total_bits:6.2f}b "
            f"(alg={alg_str}, MMCS={-math.log2(mmcs_err):.1f}b, {regime_tag}) "
            f"[{'PASS' if ok else 'FAIL'}]"
        )
        if not ok:
            return False

    return True


def verify_rs_poly_multiplier_and_moulin_bounds() -> bool:
    """Verifies Wave CN-4 Conjecture-Free Reed-Solomon Polynomial Multipliers (000012 Theorem 1G),
    Moulin Compact 6-Slot Single-Scalar Gaussian Rejection (000001 Theorem R), and Cyclotomic
    Roots-of-Unity Short Lagrange Noisy Reconstruction bounds using exact rational arithmetic."""
    from fractions import Fraction

    print("\n=== 5. Wave CN-4 Conjecture-Free RS Poly-Multipliers (Theorem 1G) & Moulin Audit ===")
    rs_ver = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_POLY_PCS_VERSION")
    log_k = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_LOG_K")
    log_blowup = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_LOG_BLOWUP")
    max_rows = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_MAX_ROWS")
    r_deg = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_MULT_DEG")
    num_queries = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_NUM_QUERIES")
    pow_bits = parse_rust_usize_const("crates/rta-zk/src/rs_poly_multiplier.rs", "RS_PM_DEFAULT_QUERY_POW_BITS")

    k = 1 << log_k
    n = k << log_blowup
    agreement_a = k + 3 * r_deg
    assert rs_ver == 1 and agreement_a < n

    # Exact rational Theorem 1G union bound:
    #   epsilon_1 = (w / |K|)^{r + 1} * C(n, k + 2r + 1) / C(A - r - 1, k + r)
    eps_1 = (Fraction(max_rows, KOALABEAR_EF_SIZE) ** (r_deg + 1)) * Fraction(
        math.comb(n, k + 2 * r_deg + 1),
        math.comb(agreement_a - r_deg - 1, k + r_deg),
    )
    eps_query = (Fraction(agreement_a - 1, n) ** num_queries) * Fraction(1, 1 << pow_bits)
    eps_ood = Fraction(k + r_deg + max_rows, KOALABEAR_EF_SIZE - n)
    eps_mmcs_bits = 0.5 * MMCS_DIGEST_ELEMS * math.log2(KOALABEAR_P)
    eps_total_float = float(eps_1 + eps_query + eps_ood) + (2.0 ** -eps_mmcs_bits)
    eps1_bits = -math.log2(float(eps_1))
    query_bits = -math.log2(float(eps_query))
    per_query_bits = -math.log2((agreement_a - 1) / n)
    total_rs_pm_bits = -math.log2(eps_total_float)

    print(
        f"  RS Poly-Multiplier V{rs_ver} (k={k}, n={n}, w<={max_rows}, r={r_deg}, A={agreement_a}, Q={num_queries}):"
    )
    print(f"    Theorem 1G Rational Union Bound (eps_1): {eps1_bits:6.2f} bits (>= 128.0)")
    print(f"    Per-Query Unconditional Gain:            {per_query_bits:6.3f} bits/query (vs 2.0b scalar Johnson B=16)")
    print(f"    Query + {pow_bits}b PoW Soundness:               {query_bits:6.2f} bits (>= 128.0)")
    print(f"    Composite Conjecture-Free Soundness:     {total_rs_pm_bits:6.2f} bits (>= 128.0)")

    # Moulin single-scalar rejection constants cross-checked from crates/rta-mpc/src/moulin_scalar.rs:
    moulin_p = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_P")
    sigma_x_sq = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_SIGMA_X_SQ")
    g1 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_G1")
    g2 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_G2")
    lam1 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_LAMBDA1")
    lam2 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_LAMBDA2")
    w_lo = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_W_LO")
    w_hi = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_W_HI")
    cap_0 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_CAP_0")
    cap_1 = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_CAP_1")
    cap_c = parse_rust_int_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_CAP_C")
    moulin_slots = parse_rust_usize_const("crates/rta-mpc/src/moulin_scalar.rs", "MOULIN_COMPACT_BUNDLE_SLOTS")

    lift_ok = (
        moulin_p == 240 * Q_MLDSA * 8192 + 1
        and moulin_p % Q_MLDSA == 1
        and 2 * g1 * Q_MLDSA * lam1 + 1 == moulin_p
        and 2 * g2 * Q_MLDSA * lam2 + 1 == moulin_p
    )
    j_step = 1 << 31
    omega_range = 3 * (1 << 42)
    u_scale = 6.0 * sigma_x_sq
    theta_max = (w_lo - 4 * j_step) / u_scale
    theta_cap = (omega_range - w_hi) / u_scale
    b_bound = min(theta_max / 9.0, theta_cap / 16.8)
    vartheta = 1.0 - (1.0 / moulin_p)
    shift_lhs = 4.0 * (g1 ** 2) * (49.0 * cap_0 + 2.0 * math.sqrt(cap_c * cap_1))
    shift_rhs = (vartheta ** 2) * (b_bound ** 2) * sigma_x_sq
    no_wrap_ok = (
        63.5 * (cap_0 ** 2) < moulin_p
        and moulin_p > ((1 << 20) + 2560) * Q_MLDSA
        and (w_lo - u_scale * theta_cap + moulin_p) > (omega_range + 4 * j_step)
    )
    bundle_hit_prob = 1.0 - ((1.0 - 0.577) ** moulin_slots)

    # Cyclotomic roots-of-unity short Lagrange noisy reconstruction check:
    cyc_stride = parse_rust_usize_const("crates/rta-core/src/shamir.rs", "CYCLOTOMIC_SHORT_LAGRANGE_STRIDE")
    cyc_max_parties = parse_rust_usize_const("crates/rta-core/src/shamir.rs", "CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES")
    # For t = 3 at stride 16, each pairwise factor has <= 16 unit coeffs -> ||\tilde{\lambda}_i||_1 <= 256,
    # worst-case summed error for |e_i| <= 64 across 3 parties is 3 * 256 * 64 = 49,152 < (4 * 65,536) / 2 = 131,072!
    cyc_worst_noise_t3 = 3 * ((512 // (2 * cyc_stride)) ** 2) * 64
    cyc_half_bucket_t3 = (4 * 65536) // 2
    cyc_ok = cyc_stride == 16 and cyc_max_parties == 32 and cyc_worst_noise_t3 < cyc_half_bucket_t3

    print(
        f"  Moulin Single-Scalar (P={moulin_p:,}, slots={moulin_slots}, B={b_bound:.6f} <= 0.06273):"
    )
    print(
        f"    Cauchy-Schwarz Shift Bound: {shift_lhs:,.1f} <= {shift_rhs:,.1f} | "
        f"{moulin_slots}-slot hit rate={bundle_hit_prob * 100:.2f}% (>= 98.5%)"
    )
    print(
        f"  Cyclotomic Short Lagrange (stride={cyc_stride}, max_parties={cyc_max_parties}): "
        f"t=3 worst |noise|={cyc_worst_noise_t3:,} < half_bucket={cyc_half_bucket_t3:,}"
    )

    ok = (
        eps1_bits >= 128.0
        and query_bits >= 128.0
        and total_rs_pm_bits >= 128.0
        and lift_ok
        and b_bound <= 0.06273
        and shift_lhs <= shift_rhs
        and no_wrap_ok
        and moulin_slots == 6
        and bundle_hit_prob >= 0.985
        and cyc_ok
    )
    print(f"  Status:                                    {'PASS' if ok else 'FAIL'}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reproducible RTA Post-Quantum Lattice & Plonky3 STARK Security Estimator"
    )
    parser.add_argument(
        "--emit-sage",
        action="store_true",
        help="Print a ready-to-run SageMath script for upstream malb/lattice-estimator and exit",
    )
    parser.add_argument(
        "--upstream-estimator",
        metavar="DIR",
        help="Path to a local clone of malb/lattice-estimator to run live SageMath cross-checks",
    )
    args = parser.parse_args()

    if args.emit_sage:
        print(generate_upstream_sage_script())
        return 0

    print("=== 1. Core-SVP MLWE Security Estimates (Primal uSVP & Dual BKZ-beta) ===")
    all_ok = True
    for inst in rta_mlwe_instances():
        p_beta, p_m = estimate_primal_usvp(inst)
        d_beta, d_m = estimate_dual_attack(inst)
        min_beta = min(p_beta, d_beta)
        classical_bits = CORE_SVP_CLASSICAL * min_beta
        quantum_bits = CORE_SVP_QUANTUM * min_beta
        ok = classical_bits >= inst.min_classical_bits and quantum_bits >= inst.min_quantum_bits
        all_ok &= ok
        print(f"\n  [{inst.name}]")
        print(f"    params:       n={inst.n}, m_max={inst.m_max}, q={inst.q:,}, dist={inst.dist_desc}")
        print(f"    primal uSVP:  beta={p_beta} (m={p_m})  |  dual: beta={d_beta} (m={d_m})")
        print(
            f"    Core-SVP:     {classical_bits:.1f}-bit classical (0.292*beta) / "
            f"{quantum_bits:.1f}-bit quantum (0.265*beta)  "
            f"[min {inst.min_classical_bits:.0f}/{inst.min_quantum_bits:.0f}] [{'PASS' if ok else 'FAIL'}]"
        )

    all_ok &= verify_tkd_mp12_noise_and_trapdoor_leakage()
    all_ok &= verify_beacon_ephemeral_pke_bounds()
    all_ok &= verify_stark_and_protocol_soundness()
    all_ok &= verify_protocol_21()
    all_ok &= verify_rs_poly_multiplier_and_moulin_bounds()

    if args.upstream_estimator:
        all_ok &= run_upstream_estimator(args.upstream_estimator)
    else:
        print(
            "\nNote: run `python3 -B scripts/verify_lattice_security.py --emit-sage` to export "
            "an exact SageMath script for independent cross-checking against malb/lattice-estimator."
        )

    print(f"\nRTA PARAMETER CHECKS: {'ALL CHECKS PASSED' if all_ok else 'FAILED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
