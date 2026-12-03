// Reference: https://www.nesdev.org/wiki/PPU_registers
use bitflags::{Flags, bitflags};

bitflags! {

    // 7  bit  0
    // ---- ----
    // BGRs bMmG
    // |||| ||||
    // |||| |||+- Greyscale (0: normal color, 1: produce a greyscale display)
    // |||| ||+-- 1: Show background in leftmost 8 pixels of screen, 0: Hide
    // |||| |+--- 1: Show sprites in leftmost 8 pixels of screen, 0: Hide
    // |||| +---- 1: Show background
    // |||+------ 1: Show sprites
    // ||+------- Emphasize red
    // |+-------- Emphasize green
    // +--------- Emphasize blue
    pub struct MaskRegister: u8 {
        const GREYSCALE                = 0b00000001;
        const LEFTMOST_8P_BACKGROUND   = 0b00000010;
        const LEFTMOST_8P_SPRITE       = 0b00000100;
        const SHOW_BACKGROUND          = 0b00001000;
        const SHOW_SPRITES             = 0b00010000;
        const EMPHASISE_RED            = 0b00100000;
        const EMPHASISE_GREEN          = 0b01000000;
        const EMPHASISE_BLUE           = 0b10000000;
    }
}

pub enum Color {
    Red,
    Green,
    Blue,
}

impl MaskRegister {
    pub fn new() -> Self {
        MaskRegister::from_bits_truncate(0b0000_0000)
    }

    /// Return true if the greyscale bit is set.
    pub fn is_grayscale(&self) -> bool {
        self.contains(MaskRegister::GREYSCALE)
    }

    /// Return true if the bit for showing 8 leftmost background pixels is set.
    pub fn leftmost_8pxl_background(&self) -> bool {
        self.contains(MaskRegister::LEFTMOST_8P_BACKGROUND)
    }

    /// Return true if the bit for showing 8 leftmost sprite pixels is set.
    pub fn leftmost_8pxl_sprite(&self) -> bool {
        self.contains(MaskRegister::LEFTMOST_8P_SPRITE)
    }

    /// Return true if the show background bit is set.
    pub fn show_background(&self) -> bool {
        self.contains(MaskRegister::SHOW_BACKGROUND)
    }

    /// Return true if the show sprite background bit is set.
    pub fn show_sprites(&self) -> bool {
        self.contains(MaskRegister::SHOW_SPRITES)
    }

    /// Return a vector of Color to be emphasized
    pub fn emphasize(&self) -> Vec<Color> {
        let mut result = vec![];

        if self.contains(MaskRegister::EMPHASISE_RED) {
            result.push(Color::Red);
        }
        if self.contains(MaskRegister::EMPHASISE_BLUE) {
            result.push(Color::Blue);
        }
        if self.contains(MaskRegister::EMPHASISE_GREEN) {
            result.push(Color::Green);
        }

        result
    }

    /// Set the content of the PPU Mask register.
    pub fn update(&mut self, data: u8) {
        self.clear();
        self.insert(Self::from_bits_truncate(data));
    }
}
