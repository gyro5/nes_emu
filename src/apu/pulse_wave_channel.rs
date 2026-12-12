/// ## APU Pulse wave channels:
///
/// APU has 2 pulse wave channels, mapped to 0x4000-0x4003 and 0x4004-0x4007
/// in the CPU address space, respectively.
///
/// For each channel, the 4 bytes are:
/// - Byte 1: DDLC_VVVV - Duty cycle (D), Envelope loop / Length counter (L),
///                       Constant volume (C), Volume / Envelope divider (V)
/// - Byte 2: EPPP_NSSS - Sweep: Enabled (E), Period (P), Negate (N), Shift (S)
/// - Byte 3: TTTT_TTTT - LSB of timer
/// - Byte 4: LLLL_LTTT - Length counter load (L), MSB of timer (T)
pub struct PulseChannel {
    ctrl_bytes: [u8; 4],
    volume: f32,
    pulse_width: f32,
    timer: u16,
    phase: f32,
}

#[derive(Debug)]
pub enum PulseChannelByte {
    PulseByte1, // 0x4000 | 0x4004
    PulseByte2, // 0x4001 | 0x4005
    PulseByte3, // 0x4002 | 0x4006
    PulseByte4, // 0x4003 | 0x4007
}

impl PulseChannel {
    // Ref: https://www.nesdev.org/wiki/Cycle_reference_chart#Clock_rates
    const CPU_FREQ: f32 = 1789773.0;

    pub fn new() -> Self {
        PulseChannel {
            ctrl_bytes: [0; 4],
            volume: 0.1,
            pulse_width: 0.0,
            timer: 0,
            phase: 0.0,
        }
    }

    /// Read a byte from any address of this channel
    pub fn read(&self, byte: PulseChannelByte) -> u8 {
        match byte {
            PulseChannelByte::PulseByte1 => self.ctrl_bytes[0],
            PulseChannelByte::PulseByte3 => self.ctrl_bytes[1],
            PulseChannelByte::PulseByte2 => self.ctrl_bytes[2],
            PulseChannelByte::PulseByte4 => self.ctrl_bytes[3],
        }
    }

    /// Update a byte for any address of this channel
    pub fn update(&mut self, byte: PulseChannelByte, data: u8) {
        // TODO ignore envelope and length counter for now.
        // only update pulse width and frequency. Use a fix volume
        match byte {
            // Pulse settings byte: DDLC_VVVV
            PulseChannelByte::PulseByte1 => {
                self.ctrl_bytes[0] = data;

                self.pulse_width = match data >> 6 {
                    0 => 0.125,
                    1 => 0.25,
                    2 => 0.5,
                    3 => 0.75,
                    _ => panic!("Should not happen: only 2 bits used for duty cycle"),
                };
                // TODO length counter, volume, envelope
            }

            // Sweep control byte: EPPP_NSSS
            PulseChannelByte::PulseByte2 => {
                self.ctrl_bytes[1] = data;

                // TODO
            },

            // Timer LSB
            PulseChannelByte::PulseByte3 => {
                self.ctrl_bytes[2] = data;

                // Clear LSB byte then replace with the new data byte
                self.timer = self.timer & 0b0000_0000 | data as u16;
            }

            // Length counter load value & timer MSB: LLLL_LTTT
            PulseChannelByte::PulseByte4 => {
                self.ctrl_bytes[3] = data;

                // Clear the top 3 bits and replace with the new 3 bits
                // NOTE: the parentheses below is SUPER IMPORTANT, bc otherwise 0b111
                // will be << 8 before &-ing with data, which basically zero out data.
                self.timer = (self.timer & 0b000_1111_1111) | ((data as u16 & 0b111) << 8);
            }
        }
    }

    pub fn get_freq(&self) -> f32 {
        // See: https://www.nesdev.org/wiki/APU_Pulse#Sequencer_operation
        Self::CPU_FREQ / (16.0 * (self.timer as f32 + 1.0))
    }

    pub fn get_one_sample(&mut self) -> f32 {
        let res = if self.phase <= self.pulse_width {
            self.volume
        }
        else {
            -self.volume
        };

        // TODO fix hard code
        self.phase = (self.phase + self.get_freq() / 44100.0) % 1.0;
        res
    }
}
