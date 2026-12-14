use crate::apu::{APUChannel, envelope::Envelope, length_counter::LengthCounter};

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

    // Timer value (T), control the sound frequency (aka sequencer)
    timer_period: u16,
    timer: u16,

    // Duty cycle (D), control the square wave shape
    duty_cycle: [u8; 8],
    duty_idx: u8,

    // Length counter (L), control the sound length
    pub length_counter: LengthCounter,

    // Envelope (L, C, V)
    pub envelope: Envelope,

    // Sweep control
    sweep_reload: bool,
    sweep_enabled: bool,
    sweep_clock_period: u8,
    sweep_shift: u8,
    sweep_negate_flag: bool,
    sweep_counter: u8,
    target_period: u16,
}

#[derive(Debug)]
pub enum PulseChannelByte {
    PulseByte1, // 0x4000 | 0x4004
    PulseByte2, // 0x4001 | 0x4005
    PulseByte3, // 0x4002 | 0x4006
    PulseByte4, // 0x4003 | 0x4007
}

impl PulseChannel {
    pub fn new() -> Self {
        PulseChannel {
            ctrl_bytes: [0; 4],
            timer_period: 0,
            timer: 0,
            duty_cycle: [0; 8],
            duty_idx: 0,
            length_counter: LengthCounter::new(),
            envelope: Envelope::new(),
            sweep_enabled: false,
            sweep_reload: false,
            sweep_clock_period: 0,
            sweep_shift: 0,
            sweep_negate_flag: false,
            target_period: 0,
            sweep_counter: 0,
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
        match byte {
            // Pulse settings byte: DDLC_VVVV
            PulseChannelByte::PulseByte1 => {
                self.ctrl_bytes[0] = data;

                // See: https://www.nesdev.org/wiki/APU_Pulse#Sequencer_operation
                self.duty_cycle.copy_from_slice(
                    &(match data >> 6 {
                        0 => [0, 1, 0, 0, 0, 0, 0, 0],
                        1 => [0, 1, 1, 0, 0, 0, 0, 0],
                        2 => [0, 1, 1, 1, 1, 0, 0, 0],
                        3 => [1, 0, 0, 1, 1, 1, 1, 1],
                        _ => panic!("Should not happen: only 2 bits used for duty cycle"),
                    }),
                );
                self.duty_idx = 0;

                // L flag (https://www.nesdev.org/wiki/APU#Pulse_($4000%E2%80%93$4007))
                // If length counter halt bit is 0, enable the length counter,
                // otherwise disable and freeze/halt it at its current value
                if data & 0b0010_0000 == 0 {
                    // 0 -> One-shot (run length counter, don't repeat)
                    self.length_counter.set_halt(false);
                    self.envelope.set_loop_flag(false);
                } else {
                    // 1 -> Infinite play
                    self.length_counter.set_halt(true);
                    self.envelope.set_loop_flag(true);
                }

                // Envelope V value
                self.envelope.set_v_value(data & 0x0F);
            }

            // Sweep control byte: EPPP_NSSS
            PulseChannelByte::PulseByte2 => {
                self.ctrl_bytes[1] = data;

                // Ref: https://www.nesdev.org/wiki/APU_Pulse#Sweep_control_($4001_/_$4005,_write)
                self.sweep_enabled = data & 0b1000_0000 != 0;
                self.sweep_clock_period = (data & 0b0111_0000) >> 4;
                self.sweep_reload = true;
                self.sweep_shift = data & 0b111;
                self.sweep_negate_flag = data & 0b1000 != 0;
            }

            // Timer LSB: TTTT_TTTT
            PulseChannelByte::PulseByte3 => {
                self.ctrl_bytes[2] = data;

                // Clear LSB byte then replace with the new data byte
                self.timer_period = self.timer_period & 0b0000_0000 | data as u16;
                self.timer = self.timer_period;
                self.update_target_period();
            }

            // Length counter load value & timer MSB: LLLL_LTTT
            PulseChannelByte::PulseByte4 => {
                self.ctrl_bytes[3] = data;

                // Clear the top 3 bits and replace with the new 3 bits
                // NOTE: the parentheses below is SUPER IMPORTANT, bc otherwise 0b111
                // will be << 8 before &-ing with data, which basically zero out data.
                self.timer_period = (self.timer_period & 0xFF) | ((data as u16 & 0b111) << 8);
                self.timer = self.timer_period;
                self.update_target_period();

                // Set the length counter load value (note that the passed value is an
                // index to the length table, not the actual length)
                self.length_counter.enable_set_length(data >> 3);

                // Writing to this byte also resets sequencer index and reload the envelope
                self.duty_idx = 0;
                self.envelope.set_start_flag();
            }
        }
    }

    /// Clock the sweep unit of the pulse channel. This should be run at half-frame frequency.
    pub fn clock_sweep_unit(&mut self) {
        if self.sweep_counter == 0 && self.sweep_enabled && self.sweep_shift != 0 && self.target_period <= 0x7FF {
            self.timer_period = self.target_period;
            self.update_target_period();
        }
        if self.sweep_counter == 0 || self.sweep_reload {
            self.sweep_counter = self.sweep_clock_period;
            self.sweep_reload = false;

        }
    }

    /// Update the target period according to the sweep unit. The target period is updated
    /// when the timer period is updated (byte 3 & 4 write), or when the sweep unit updates it.
    fn update_target_period(&mut self) {
        // TODO 2 pulse channels use different negation (1's vs 2's complement)
        let change_amount = self.timer_period >> self.sweep_shift;
        self.target_period = if self.sweep_negate_flag {
            self.timer_period.saturating_sub(change_amount)
        } else {
            self.timer_period + change_amount
        };
    }
}

impl APUChannel for PulseChannel {
    fn get_one_sample(&self) -> u8 {
        // Sample should be calculated only when needed, aka when polled
        if self.timer_period >= 8 && self.length_counter.is_enabled() && self.target_period <= 0x7FF
        {
            self.duty_cycle[self.duty_idx as usize] * self.envelope.get_one_sample()
        } else {
            0
        }
    }

    fn clock(&mut self) {
        // Sequencer timer counts down, wrap back to t when 0
        if self.timer == 0 {
            self.timer = self.timer_period;

            // Advance the duty cycle (equivalent to generate a (unused) sample)
            self.duty_idx = (self.duty_idx + 1) % 8;
        } else {
            self.timer -= 1;
        }
    }
}
