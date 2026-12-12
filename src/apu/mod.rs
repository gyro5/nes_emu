use crate::apu::{
    apu_control_stat_reg::ControlStatRegister,
    pulse_wave_channel::{PulseChannel, PulseChannelByte},
};

pub mod apu_control_stat_reg;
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
}

impl APU {
    pub fn new() -> Self {
        APU {
            ctrl_reg: ControlStatRegister::new(),
            pulse1: PulseChannel::new(),
            pulse2: PulseChannel::new(),
        }
    }

    /// Read from the APU control register (0x4015)
    pub fn read_ctrl_reg(&self) -> u8 {
        self.ctrl_reg.bits()
    }

    /// Write to the APU control register (0x4015)
    pub fn write_ctrl_reg(&mut self, data: u8) {
        self.ctrl_reg.update(data);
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

    // TODO refactor to iterator (see example in bookmarked waveform library)
    pub fn get_one_sample(&mut self) -> f32 {
         self.pulse1.get_one_sample() + self.pulse2.get_one_sample()
    }
}
