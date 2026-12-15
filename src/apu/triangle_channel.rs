use crate::apu::{APUChannel, length_counter::LengthCounter};

/// APU triangle wave channel
/// Ref: https://www.nesdev.org/wiki/APU_Triangle
pub struct TriangleChannel {
    ctrl_bytes: [u8; 3],
    control_flag: bool,

    // Linear counter
    linear_reload_flag: bool,
    linear_reload_value: u8,
    linear_counter: u8,

    // Sequencer (control frequency)
    timer_period: u16,
    timer: u16,
    sequencer_idx: usize,

    pub length_counter: LengthCounter,
}

pub enum TriangleChannelByte {
    TriangleByte1, // 0x4008
    // 0x4009 is unused
    TriangleByte2, // 0x400A
    TriangleByte3, // 0x400B
}

impl TriangleChannel {
    const TRIANGLE_STEPS: [u8; 32] = [
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15,
    ];

    pub fn new() -> Self {
        TriangleChannel {
            ctrl_bytes: [0; 3],
            control_flag: false,
            linear_reload_flag: false,
            linear_reload_value: 0,
            linear_counter: 0,
            timer_period: 0,
            timer: 0,
            length_counter: LengthCounter::new(),
            sequencer_idx: 0,
        }
    }

    pub fn read(&self, byte: TriangleChannelByte) -> u8 {
        match byte {
            TriangleChannelByte::TriangleByte1 => self.ctrl_bytes[0],
            TriangleChannelByte::TriangleByte2 => self.ctrl_bytes[1],
            TriangleChannelByte::TriangleByte3 => self.ctrl_bytes[2],
        }
    }

    pub fn update(&mut self, byte: TriangleChannelByte, data: u8) {
        match byte {
            // Linear counter control: CRRR_RRRR
            TriangleChannelByte::TriangleByte1 => {
                self.ctrl_bytes[0] = data;

                self.control_flag = data & 0b1000_0000 != 0;
                self.linear_reload_value = data & 0b111_1111;

                // Works the same way as L bit of pulse channel
                if self.control_flag {
                    self.length_counter.set_halt(false);
                } else {
                    self.length_counter.set_halt(true);
                }
            }

            // Timer period LSB: TTTT_TTTT
            TriangleChannelByte::TriangleByte2 => {
                self.ctrl_bytes[1] = data;

                // Clear LSB byte then replace with the new data byte
                self.timer_period = self.timer_period & 0b0000_0000 | data as u16;
                self.timer = self.timer_period;
            }

            // Length counter reload + timer MSB: LLLL_LTTT
            TriangleChannelByte::TriangleByte3 => {
                self.ctrl_bytes[2] = data;

                // Clear the top 3 bits and replace with the new 3 bits
                self.timer_period = (self.timer_period & 0xFF) | ((data as u16 & 0b111) << 8);
                self.timer = self.timer_period;

                // Set the length counter load value (note that the passed value is an
                // index to the length table, not the actual length)
                self.length_counter.enable_set_length(data >> 3);

                // Set the linear counter reload flag too
                self.linear_reload_flag = true;
            }
        }
    }

    /// This is to be run at quarter frame frequency.
    pub fn clock_linear_counter(&mut self) {
        if self.linear_reload_flag {
            self.linear_counter = self.linear_reload_value;
        } else {
            if self.linear_counter > 0 {
                self.linear_counter -= 1;
            }
        }

        if !self.control_flag {
            self.linear_reload_flag = false;
        }
    }
}

impl APUChannel for TriangleChannel {
    fn get_one_sample(&self) -> u8 {
        // Always output a value. Silencing just means halting the phase, the last
        // output is repeated.
        // See: https://www.nesdev.org/wiki/APU#Triangle_($4008%E2%80%93$400B)
        // That was my previous way, but I found that the if check below makes
        // it sound better and reduces audio cracks.
        if self.length_counter.is_enabled() && self.linear_counter > 0 {
            TriangleChannel::TRIANGLE_STEPS[self.sequencer_idx]
        } else {
            0
        }
    }

    /// The triangle channel timer runs at CPU frequency, not APU=CPU/2.
    fn clock(&mut self) {
        if self.timer == 0 {
            self.timer = self.timer_period;

            if self.length_counter.is_enabled() && self.linear_counter > 0 {
                // "Generate" a sample by advancing the sequencer index
                // The phase is freezed when the channel is silenced
                self.sequencer_idx = (self.sequencer_idx + 1) % 32;
            }
        } else {
            self.timer -= 1;
        }
    }
}
