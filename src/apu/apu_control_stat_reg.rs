use bitflags::{Flags, bitflags};

// Controller Status Register (0x4015)
bitflags! {

   // 7  bit  0
   // ---- ----
   // IF-D NT21
   // |||| ||||
   // |||| ||++- Control pulse channels 1 and 2
   // |||| ||    (0 = disable length counter; 1 = enable)
   // |||| |+--- Control triangle wave channel
   // |||| |     (0 = disable length counter; 1 = enable)
   // |||| +---- Control noise channel
   // ||||       (0 = disable length counter; 1 = enable)
   // |||+------ Control DMC channel
   // ||+------- Unused (open bus, see nesdev wiki)
   // |+-------- Frame counter interrupt (read-only, read will clear this bit)
   // |          (0: ...; 1: ...)
   // +--------- DMC sample-end IRQ asserted (?)
   pub struct ControlStatRegister: u8 {
       const PULSE1         = 0b00000001;
       const PULSE2         = 0b00000010;
       const TRIANGLE       = 0b00000100;
       const NOISE          = 0b00001000;
       const DMC            = 0b00010000;
       const UNUSED         = 0b00100000;
       const FRAME_COUNTER  = 0b01000000;
       const DMC_IRQ        = 0b10000000;
   }
}

impl ControlStatRegister {
    pub fn new() -> Self {
        ControlStatRegister::from_bits_truncate(0b0000_0000)
    }

    /// Reset the register, effectively silence all channels.
    pub fn reset(&mut self) {
        self.clear();
    }

    /// Update the register. Only writing to the 5 bits 0-4 allowed.
    pub fn update(&mut self, data: u8) {
        // Only allow writing bits 0-4
        let data = data & 0b1_1111;

        self.clear();
        self.insert(Self::from_bits_truncate(data));
    }

    /// Return true if the first pulse wave channel is enabled
    pub fn pulse_1_enabled(&self) -> bool {
        self.contains(Self::PULSE1)
    }

    /// Return true if the second pulse wave channel is enabled
    pub fn pulse_2_enabled(&self) -> bool {
        self.contains(Self::PULSE2)
    }
}
