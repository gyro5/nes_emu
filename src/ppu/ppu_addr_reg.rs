// To represent the Address register (0x2006)
pub struct AddressRegister {
    value: (u8, u8),
    is_hi_byte: bool,
}

impl AddressRegister {
    pub fn new() -> Self {
        AddressRegister {
            value: (0, 0),
            is_hi_byte: true, // High byte is set first
        }
    }

    pub fn get(&self) -> u16 {
        ((self.value.0 as u16) << 8) | (self.value.1 as u16)
    }

    fn set(&mut self, data: u16) {
        self.value.0 = (data >> 8) as u8; // High byte
        self.value.1 = (data & 0x00FF) as u8; // Low byte
    }

    pub fn update(&mut self, data: u8) {
        if self.is_hi_byte {
            self.value.0 = data;
        } else {
            self.value.1 = data;
        }

        if self.get() > 0x3FFF {
            // Mirror down address above 0x3FFF
            self.set(self.get() & 0x3FFF);
        }

        self.is_hi_byte = !self.is_hi_byte;
    }

    pub fn increment(&mut self, inc: u8) {
        // Add to the low byte
        let lo = self.value.1;
        self.value.1 = self.value.1.wrapping_add(inc);

        // Carry to high byte if wrapped around
        if lo > self.value.1 {
            self.value.0 = self.value.0.wrapping_add(1);
        }

        if self.get() > 0x3FFF {
            // Mirror down address above 0x3FFF
            self.set(self.get() & 0x3FFF);
        }
    }

    pub fn reset_latch(&mut self) {
        self.is_hi_byte = true;
    }
}
