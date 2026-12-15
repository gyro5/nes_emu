use crate::{
    apu::{
        apu_control_stat_reg::ControlStatRegister,
        pulse_wave_channel::{PulseChannel, PulseChannelByte},
        triangle_channel::{TriangleChannel, TriangleChannelByte},
    },
    constants::{AUDIO_SAMPLE_RATE, CPU_FREQ},
};

pub mod apu_control_stat_reg;
pub mod envelope;
pub mod length_counter;
pub mod pulse_wave_channel;
pub mod triangle_channel;

/*
Ref: https://www.nesdev.org/wiki/APU

The NES APU has 5 channels to create sound:
- 2 pulse wave (square wave) generators
- 1 triangle wave generator
- 1 noise generator (for explosion sounds, ...)
- 1 delta modulation channel (DMC) (for sample playback)

Each channel is mapped to 4 bytes in the CPU address space. The 5 channels
are mapped to 0x4000 to 0x4013 (in the order above, 4 bytes each channel).
0x4015 is the status and control register, 0x4017 is the frame counter
register.
*/
pub struct APU {
    // Registers
    ctrl_reg: ControlStatRegister,

    // Channels
    pulse1: PulseChannel,
    pulse2: PulseChannel,
    triangle: TriangleChannel,

    // Output buffer and timer (to send to SDL)
    samples_buffer: Vec<f32>,
    audio_sample_timer: usize,

    // Frame counter stuff
    flip_flop: bool,
    frame_counter: u32,
}

/// Trait for channels to implement
pub trait APUChannel {
    /// Return the current sample from the channel
    fn get_one_sample(&self) -> u8;

    /// Advance the channel's own timer by 1 clock tick, effectively
    /// advance its sequencer, length counter, etc.
    fn clock(&mut self);
}

impl APU {
    /// Number of samples the APU will generate each frame at 60 FPS, with the given
    /// audio sampling rate. The APU clocks at the same rate as the CPU, thus CPU_FREQ.
    const CPU_CYCLES_PER_AUDIO_SAMPLE: usize = (CPU_FREQ / AUDIO_SAMPLE_RATE).round() as usize;

    // Magic numbers from: https://www.nesdev.org/wiki/APU_Frame_Counter
    const FRAME_COUNTER_STEP1: u32 = 3728;
    const FRAME_COUNTER_STEP2: u32 = 7456;
    const FRAME_COUNTER_STEP3: u32 = 11185;
    const FRAME_COUNTER_STEP4: u32 = 14914;

    pub fn new() -> Self {
        // 1024 for buffer just because this is a good amount to store about
        // the number of samples generated per frame at 60 FPS (44.1K / 60)
        APU {
            ctrl_reg: ControlStatRegister::new(),
            pulse1: PulseChannel::new(),
            pulse2: PulseChannel::new(),
            triangle: TriangleChannel::new(),
            samples_buffer: Vec::with_capacity(1024),
            audio_sample_timer: APU::CPU_CYCLES_PER_AUDIO_SAMPLE,
            flip_flop: true,
            frame_counter: 0,
        }
    }

    /// Read from the APU control register (0x4015)
    pub fn read_ctrl_reg(&self) -> u8 {
        self.ctrl_reg.bits()
    }

    /// Write to the APU control register (0x4015)
    pub fn write_ctrl_reg(&mut self, data: u8) {
        self.ctrl_reg.update(data);

        // TODO en/disable channels
        if !self.ctrl_reg.contains(ControlStatRegister::PULSE1) {
            self.pulse1.length_counter.disable();
        }
        if !self.ctrl_reg.contains(ControlStatRegister::PULSE2) {
            self.pulse2.length_counter.disable();
        }
        if !self.ctrl_reg.contains(ControlStatRegister::TRIANGLE) {
            self.triangle.length_counter.disable();
        }
    }

    /// Read a byte from the APU pulse wave channel 1 (0x4000-0x4003)
    pub fn read_pulse1(&self, byte: PulseChannelByte) -> u8 {
        self.pulse1.read(byte)
    }

    /// Write a byte to the APU pulse wave channel 1 (0x4000-0x4003)
    pub fn write_pulse1(&mut self, byte: PulseChannelByte, data: u8) {
        self.pulse1.update(byte, data);
    }

    /// Read a byte from the APU pulse wave channel 2 (0x4004-0x4007)
    pub fn read_pulse2(&self, byte: PulseChannelByte) -> u8 {
        self.pulse2.read(byte)
    }

    /// Write a byte to the APU pulse wave channel 2 (0x4004-0x4007)
    pub fn write_pulse2(&mut self, byte: PulseChannelByte, data: u8) {
        self.pulse2.update(byte, data);
    }

    /// Read a byte from the APU triangle wave channel (0x4008-0x400B)
    pub fn read_triangle(&self, byte: TriangleChannelByte) -> u8 {
        self.triangle.read(byte)
    }

    /// Write a byte to the APU triangle wave channel (0x4008-0x400B)
    pub fn write_triangle(&mut self, byte: TriangleChannelByte, data: u8) {
        self.triangle.update(byte, data);
    }

    pub fn tick(&mut self, cycles: u8) {
        // Need to clock the APU every CPU cycle because the APU generates
        // samples at the same frequency as the CPU. For every CPU cycle:
        for _ in 0..cycles {
            if self.audio_sample_timer == 0 {
                // Generate a sample when threshold reached
                let sample = self.get_mixer_sample();
                self.samples_buffer.push(sample);

                // Reset the timer
                self.audio_sample_timer = APU::CPU_CYCLES_PER_AUDIO_SAMPLE;
            } else {
                // Advance the timer
                self.audio_sample_timer -= 1;
            }

            // APU cycle every 2 CPU cycles
            if self.flip_flop {
                // Clock the pulse channels (for the sequencer)
                self.pulse1.clock();
                self.pulse2.clock();

                // Clock the frame counter. See https://www.nesdev.org/wiki/APU_Frame_Counter
                // to know when to clock what.
                match self.frame_counter {
                    APU::FRAME_COUNTER_STEP1 | APU::FRAME_COUNTER_STEP3 => {
                        self.clock_quarter_frame();
                    }
                    APU::FRAME_COUNTER_STEP2 | APU::FRAME_COUNTER_STEP4 => {
                        self.clock_quarter_frame();
                        self.clock_half_frame();
                    }
                    _ => { /* do nothing */ }
                }
                self.frame_counter += 1;
                if self.frame_counter > APU::FRAME_COUNTER_STEP4 {
                    self.frame_counter = 0;
                }
            }
            self.flip_flop = !self.flip_flop;

            // Clock the triangle channel every cycle
            self.triangle.clock();
        }
    }

    fn clock_quarter_frame(&mut self) {
        // Envelope clocks at quarter frame
        self.pulse1.envelope.clock();
        self.pulse2.envelope.clock();

        // Triangle linear counter too
        self.triangle.clock_linear_counter();
    }

    fn clock_half_frame(&mut self) {
        // Length counter clocks at half frame
        self.pulse1.length_counter.count();
        self.pulse2.length_counter.count();
        self.triangle.length_counter.count();

        // Sweep counter is also half frame
        self.pulse1.clock_sweep_unit();
        self.pulse2.clock_sweep_unit();
    }

    /// Return an audio sample to be provided to SDL
    fn get_mixer_sample(&mut self) -> f32 {
        // Use the linear approximation formula here:
        // https://www.nesdev.org/wiki/APU_Mixer
        let res = (self.pulse1.get_one_sample() + self.pulse2.get_one_sample()) as f32 * 0.00752
            + 0.00851 * self.triangle.get_one_sample() as f32;

        /* More accurate version (can have division by 0):
        let pulse1 = self.pulse1.get_one_sample() as f32;
        let pulse2 = self.pulse2.get_one_sample() as f32;
        let triangle = self.triangle.get_one_sample() as f32;

        let pulse_out = 95.88 / ((8128.0 / (pulse1 + pulse2)) + 100.0);
        let tnd_out = 159.79 / (1.0 / (triangle / 8227.0) + 100.0);

        let res = pulse_out + tnd_out;
        */

        res
    }

    pub fn get_samples_buffer(&self) -> &[f32] {
        &self.samples_buffer
    }

    pub fn clear_buffer(&mut self) {
        self.samples_buffer.clear();
    }
}
