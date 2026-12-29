
/// Audio timing and DMA ring geometry (48 kHz native LPASS audio rate).
pub const LPASS_SAMPLE_RATE_HZ: u32 = 48_000;
pub const DMA_RING_FRAMES: usize = 2048;
pub const DMA_DEFAULT_PERIOD_FRAMES: usize = 240; // 5 ms @ 48 kHz
pub const VOICE_FRAME_MAX_SAMPLES: usize = 320; // 20 ms @ 16 kHz WB-AMR / EVS

/// Fixed-capacity zero-alloc stereo PCM DMA ring buffer (24-bit signed internal headroom).
pub struct PcmDmaRing<const FRAMES: usize> {
    left: [i32; FRAMES],
    right: [i32; FRAMES],
    head: usize,
    tail: usize,
    count: usize,
    period_frames: usize,
    frames_since_irq: usize,
    period_irq_pending: bool,
    total_frames_transferred: u64,
    xruns: u32,
}

impl<const FRAMES: usize> PcmDmaRing<FRAMES> {
    pub const fn new(period_frames: usize) -> Self {
        Self {
            left: [0i32; FRAMES],
            right: [0i32; FRAMES],
            head: 0,
            tail: 0,
            count: 0,
            period_frames,
            frames_since_irq: 0,
            period_irq_pending: false,
            total_frames_transferred: 0,
            xruns: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        FRAMES
    }

    pub const fn available_frames(&self) -> usize {
        self.count
    }

    pub const fn free_frames(&self) -> usize {
        FRAMES - self.count
    }

    pub const fn period_irq_pending(&self) -> bool {
        self.period_irq_pending
    }

    pub const fn total_frames(&self) -> u64 {
        self.total_frames_transferred
    }

    pub const fn xruns(&self) -> u32 {
        self.xruns
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        self.frames_since_irq = 0;
        self.period_irq_pending = false;
    }

    pub fn acknowledge_period_irq(&mut self) -> bool {
        let was = self.period_irq_pending;
        self.period_irq_pending = false;
        was
    }

    /// Pushes one stereo frame `(l, r)`. Returns `false` if ring is full (increments xruns).
    pub fn push_frame(&mut self, l: i32, r: i32) -> bool {
        if self.count >= FRAMES {
            self.xruns = self.xruns.saturating_add(1);
            return false;
        }
        self.left[self.head] = l;
        self.right[self.head] = r;
        self.head = (self.head + 1) % FRAMES;
        self.count += 1;
        true
    }

    /// Pops one stereo frame `(l, r)` as DMA consumes/delivers it and updates period IRQ state.
    pub fn pop_frame(&mut self) -> Option<(i32, i32)> {
        if self.count == 0 {
            return None;
        }
        let l = self.left[self.tail];
        let r = self.right[self.tail];
        self.tail = (self.tail + 1) % FRAMES;
        self.count -= 1;
        self.total_frames_transferred = self.total_frames_transferred.saturating_add(1);
        self.frames_since_irq += 1;
        if self.period_frames > 0 && self.frames_since_irq >= self.period_frames {
            self.frames_since_irq -= self.period_frames;
            self.period_irq_pending = true;
        }
        Some((l, r))
    }

    /// Marks `frames` as newly captured by WRDMA so capture period IRQ fires cleanly.
    pub fn account_capture_period(&mut self, frames: usize) {
        self.total_frames_transferred = self.total_frames_transferred.saturating_add(frames as u64);
        self.frames_since_irq += frames;
        if self.period_frames > 0 && self.frames_since_irq >= self.period_frames {
            self.frames_since_irq %= self.period_frames;
            self.period_irq_pending = true;
        }
    }
}

/// Fixed-point 8-tap Normalized LMS (NLMS) Dual-Mic Noise Subtractor / Beamformer.
///
/// Primary bottom microphone (`MicPrimaryBottom`) captures `speech + ambient_noise`.
/// Secondary top microphone (`MicSecondaryTop`) captures `ambient_noise` reference.
/// The adaptive FIR filter estimates the acoustic coupling from secondary -> primary and
/// subtracts correlated ambient noise in real time using pure integer Q15 arithmetic.
pub struct DualMicNoiseCanceller {
    /// Adaptive FIR filter weights in Q15 (`32768 == 1.0`).
    weights: [i32; 8],
    /// Secondary microphone delay line.
    ref_hist: [i32; 8],
    /// Step size mu in Q15 (default ~0.25 -> `8192`).
    mu_q15: i32,
    /// Regularization floor to prevent division blowup during silence.
    reg_floor: i64,
    pub enabled: bool,
}

impl DualMicNoiseCanceller {
    pub const fn new() -> Self {
        Self {
            weights: [0i32; 8],
            ref_hist: [0i32; 8],
            mu_q15: 8192, // 0.25
            reg_floor: 4096,
            enabled: true,
        }
    }

    pub fn reset(&mut self) {
        self.weights = [0i32; 8];
        self.ref_hist = [0i32; 8];
    }

    pub const fn weights(&self) -> &[i32; 8] {
        &self.weights
    }

    /// Processes a single pair `(primary_bottom, secondary_top)` and returns noise-reduced speech.
    pub fn process_sample(&mut self, primary: i16, secondary: i16) -> i16 {
        if !self.enabled {
            return primary;
        }
        // Shift reference delay line
        let mut i = 7;
        while i > 0 {
            self.ref_hist[i] = self.ref_hist[i - 1];
            i -= 1;
        }
        self.ref_hist[0] = secondary as i32;

        // Predict correlated noise: y = sum(w[k] * x[k]) >> 15
        let mut pred: i64 = 0;
        let mut energy: i64 = self.reg_floor;
        for k in 0..8 {
            let x = self.ref_hist[k] as i64;
            pred += (self.weights[k] as i64) * x;
            energy += x * x;
        }
        let noise_est = (pred >> 15) as i32;
        let err = (primary as i32) - noise_est;

        // NLMS weight update: w[k] += (mu * err * x[k]) / energy
        for k in 0..8 {
            let num = (self.mu_q15 as i64) * (err as i64) * (self.ref_hist[k] as i64);
            let delta = (num / energy) as i32;
            let updated = self.weights[k].saturating_add(delta);
            // Clamp weights to [-2.0, +2.0] in Q15 to guarantee BIBO stability
            self.weights[k] = updated.clamp(-65_536, 65_536);
        }

        err.clamp(i16::MIN as i32, i16::MAX as i32) as i16
    }

    /// Processes paired slices of primary and secondary samples into `out`.
    pub fn process_block(&mut self, primary: &[i16], secondary: &[i16], out: &mut [i16]) -> usize {
        let n = primary.len().min(secondary.len()).min(out.len());
        for i in 0..n {
            out[i] = self.process_sample(primary[i], secondary[i]);
        }
        n
    }
}

