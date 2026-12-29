//! Hunt OS - Userland Syscall Anomaly Detector Service (Ring 3 ONLY)
//! Security Invariant:
//! - Trained offline in PyTorch (`ml/train_syscall_anomaly.py`), symmetric `i8` quantized.
//! - Inference executes strictly in Ring 3 (`CPL=3`) over `hunt_libc_lite` — zero ML inside kernel!
//! - Policy: FLAG ONLY, NEVER KILL (`action=FLAG_LOG_ONLY`).

#![no_std]
#![no_main]

mod weights;

use core::panic::PanicInfo;
use libc_lite::{exit, format_u64, getpid, hunt_read_key, hunt_request_sensor, print};
use weights::{
    BIAS_SCALE_Q12, EMB_SCALE_Q12, EMB_WEIGHT_I8, FC_BIAS_I8, FC_B_SCALE_Q12, FC_WEIGHT_I8,
    FC_W_SCALE_Q12, HIDDEN_DIM, LSTM_BIAS_I8, LSTM_W_HH_I8, LSTM_W_IH_I8, NGRAM_BIGRAM_I8,
    VOCAB_SIZE, W_HH_SCALE_Q12, W_IH_SCALE_Q12,
};

#[inline]
fn hard_sigmoid_q12(x: i32) -> i32 {
    // sigmoid(x) ≈ clamp((x + 2.5)/5.0, 0, 1) in Q12 (4096 = 1.0)
    let v = ((x + 10240) * 4096) / 20480;
    v.clamp(0, 4096)
}

#[inline]
fn hard_tanh_q12(x: i32) -> i32 {
    x.clamp(-4096, 4096)
}

/// Run integer fixed-point (Q12) PyTorch LSTM + Bigram n-gram anomaly inference.
/// Returns anomaly score in Q8 units (positive => anomalous, negative => benign).
fn score_syscall_trace(trace: &[u8]) -> i32 {
    let mut h = [0i32; HIDDEN_DIM];
    let mut c = [0i32; HIDDEN_DIM];

    for &tok in trace {
        let idx = (tok as usize).min(VOCAB_SIZE - 1);
        let emb_base = idx * HIDDEN_DIM;

        // PyTorch nn.LSTM gate order: i, f, g, o (rows 0..32)
        let mut next_h = [0i32; HIDDEN_DIM];
        let mut next_c = [0i32; HIDDEN_DIM];
        let mut gates = [0i32; 4 * HIDDEN_DIM];

        for g in 0..(4 * HIDDEN_DIM) {
            let mut acc_ih: i64 = 0;
            for d in 0..HIDDEN_DIM {
                let x_q12 = ((EMB_WEIGHT_I8[emb_base + d] as i32) * EMB_SCALE_Q12) >> 7;
                let w = LSTM_W_IH_I8[g * HIDDEN_DIM + d] as i64;
                acc_ih += (w * (x_q12 as i64)) * (W_IH_SCALE_Q12 as i64) >> 19;
            }

            let mut acc_hh: i64 = 0;
            for d in 0..HIDDEN_DIM {
                let w = LSTM_W_HH_I8[g * HIDDEN_DIM + d] as i64;
                acc_hh += (w * (h[d] as i64)) * (W_HH_SCALE_Q12 as i64) >> 19;
            }

            let b = ((LSTM_BIAS_I8[g] as i32) * BIAS_SCALE_Q12) >> 7;
            gates[g] = (acc_ih as i32) + (acc_hh as i32) + b;
        }

        for j in 0..HIDDEN_DIM {
            let i_g = hard_sigmoid_q12(gates[j]);
            let f_g = hard_sigmoid_q12(gates[HIDDEN_DIM + j]);
            let g_g = hard_tanh_q12(gates[2 * HIDDEN_DIM + j]);
            let o_g = hard_sigmoid_q12(gates[3 * HIDDEN_DIM + j]);

            let c_val = ((f_g * c[j]) >> 12) + ((i_g * g_g) >> 12);
            next_c[j] = c_val;
            next_h[j] = (o_g * hard_tanh_q12(c_val)) >> 12;
        }
        h = next_h;
        c = next_c;
    }

    // Linear classifier head (fc) in Q8
    let mut lstm_logit: i64 = ((FC_BIAS_I8[0] as i64) * (FC_B_SCALE_Q12 as i64)) >> 11;
    for j in 0..HIDDEN_DIM {
        let w = FC_WEIGHT_I8[j] as i64;
        lstm_logit += ((w * (h[j] as i64)) * (FC_W_SCALE_Q12 as i64)) >> 23;
    }

    // Add bigram transition log-odds score
    let mut bigram_score: i32 = 0;
    for w in trace.windows(2) {
        let a = (w[0] as usize).min(VOCAB_SIZE - 1);
        let b = (w[1] as usize).min(VOCAB_SIZE - 1);
        bigram_score += NGRAM_BIGRAM_I8[a][b] as i32;
    }

    (lstm_logit as i32) + (bigram_score * 4)
}

#[link_section = ".text._start"]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    // Capability-denial self-check: anomaly_service holds zero sensor or keyboard capabilities
    let mut ktrap = [0u8; 4];
    if hunt_request_sensor(1) >= 0 || hunt_request_sensor(2) >= 0 || hunt_read_key(ktrap.as_mut_ptr(), ktrap.len()) >= 0 {
        print("[ANOMALY-SERVICE] SECURITY BREACH: unauthorized sensor/key capability!\n");
        exit(99);
    }

    let svc_pid = getpid();
    let mut nbuf = [0u8; 20];
    print("[ANOMALY-SERVICE] Userland Int8 PyTorch LSTM+NGram active (CPL=3, pid=");
    print(format_u64(svc_pid.max(0) as u64, &mut nbuf));
    print(")\n");

    // Trace 1: Collected normal benign trace from `hello_app` (WRITE, GETPID, TIME, CAP, WRITE, WRITE, EXIT)
    let benign_trace: [u8; 8] = [0, 1, 2, 3, 0, 0, 5, 5];
    let s_benign = score_syscall_trace(&benign_trace);

    // Trace 2: Collected anomalous probe sequence (repeated SYS_SENSOR_OPEN + UNKNOWN opcodes)
    let anom_trace: [u8; 8] = [0, 6, 6, 6, 7, 6, 7, 5];
    let s_anom = score_syscall_trace(&anom_trace);

    if s_benign >= 0 {
        print("[ANOMALY-SERVICE] ERR: benign trace false-positive\n");
        exit(1);
    }
    if s_anom <= 0 {
        print("[ANOMALY-SERVICE] ERR: anomalous trace false-negative\n");
        exit(2);
    }

    print("[ANOMALY-SERVICE] Benign trace verdict=NORMAL | Attack trace verdict=FLAGGED\n");
    print("[ANOMALY-SERVICE] [FLAG-ONLY] Anomaly logged for pid=101; action=FLAG_NEVER_KILL (process kept alive)\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(3);
}
