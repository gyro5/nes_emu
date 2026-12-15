// Reference: https://www.nesdev.org/wiki/PPU_registers

pub struct ScrollRegister {
    pub scroll_x: u8,
    pub scroll_y: u8,
    latch: bool,
}

impl ScrollRegister {
    pub fn new() -> Self {
        ScrollRegister {
            scroll_x: 0,
            scroll_y: 0,
            latch: false,
        }
    }

    /// Write to the PPU scroll register. This had the side effect of
    /// switching between scroll_x and scroll_y between writes.
    pub fn write(&mut self, data: u8) {
        if !self.latch {
            self.scroll_x = data;
        } else {
            self.scroll_y = data;
        }
        self.latch = !self.latch;
    }

    /// Reset the scroll latch to false (next write to scroll_x)
    pub fn reset_latch(&mut self) {
        self.latch = false;
    }
}
