/// APU length counter
/// See: https://www.nesdev.org/wiki/APU_Length_Counter
pub struct LengthCounter {
    length: u8,
    halt: bool,
}

impl LengthCounter {
    const LENGTH_TABLE: [u8; 32] = [
        10, 254, 20, 2, 40, 4, 80, 6, 160, 8, 60, 10, 14, 12, 26, 14, 12, 16, 24, 18, 48, 20, 96,
        22, 192, 24, 72, 26, 16, 28, 32, 30,
    ];

    pub fn new() -> Self {
        LengthCounter {
            length: 0,
            halt: false,
        }
    }

    /// Enable the counter and set its starting length
    pub fn enable_set_length(&mut self, length_idx: u8) {
        self.length = Self::LENGTH_TABLE[length_idx as usize];
    }

    /// Disable the length counter, effectively silence the corresponding channel
    pub fn disable(&mut self) {
        self.length = 0;
    }

    /// Return true if enabled, false if disabled (channel silenced)
    pub fn is_enabled(&self) -> bool {
        self.length != 0
    }

    /// Set the halt status for the length counter. This does not reset
    /// the current length, only stops the counter from counting down.
    pub fn set_halt_enabled(&mut self, enabled: bool) {
        self.halt = enabled;
    }

    /// Count down the length counter
    pub fn count(&mut self)  {
        if !self.halt && self.length > 0 {
            self.length -= 1;
        }
    }
}
