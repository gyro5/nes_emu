use crate::{
    apu::{
        apu_control_stat_reg::ControlStatRegister,
        pulse_wave_channel::{PulseChannel, PulseChannelByte},
    },
    constants::{AUDIO_SAMPLE_RATE, CPU_FREQ},
};

pub mod apu_control_stat_reg;
pub mod length_counter;
pub mod pulse_wave_channel;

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
    ctrl_reg: ControlStatRegister,
    pulse1: PulseChannel,
    pulse2: PulseChannel,
    samples_buffer: Vec<f32>,
    timer: usize,
    flip_flop: bool,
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
    const CYCLES_PER_AUDIO_SAMPLE: usize = (CPU_FREQ / AUDIO_SAMPLE_RATE).round() as usize;

    pub fn new() -> Self {
        // 1024 for buffer just because this is a good amount to store about
        // the number of samples generated per frame at 60 FPS (44.1K / 60)
        APU {
            ctrl_reg: ControlStatRegister::new(),
            pulse1: PulseChannel::new(),
            pulse2: PulseChannel::new(),
            samples_buffer: Vec::with_capacity(1024),
            timer: APU::CYCLES_PER_AUDIO_SAMPLE,
            flip_flop: true,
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

    pub fn tick(&mut self, cycles: u8) {
        // Need to clock the APU every CPU cycle because the APU generates
        // samples at the same frequency as the CPU. For every CPU cycle:
        for _ in 0..cycles {
            // Increment the timer
            if self.timer == 0 {
                self.timer = APU::CYCLES_PER_AUDIO_SAMPLE;
                let sample = self.get_mixer_sample();
                self.samples_buffer.push(sample);
            } else {
                self.timer -= 1;
            }

            // Clock the pulse channels every 2 cycles
            if self.flip_flop {
                self.pulse1.clock();
                self.pulse2.clock();
            }
            self.flip_flop = !self.flip_flop;

            // Clock the triangle channel every cycle
            // self.triangle.clock();

            // Generate a sample when threshold reached
        }
    }

    // TODO refactor to iterator (see example in bookmarked waveform library)
    fn get_mixer_sample(&mut self) -> f32 {
        let sample_u8 = self.pulse1.get_one_sample() + self.pulse2.get_one_sample();
        sample_u8 as f32 * 0.15
    }

    pub fn get_samples_buffer(&self) -> &[f32] {
        &self.samples_buffer
    }

    pub fn clear_buffer(&mut self) {
        self.samples_buffer.clear();
    }
}
