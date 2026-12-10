use bitflags::bitflags;

/*
## How joypad works

2 joypads, mapped to 0x4016 and 0x4017 in CPU address space. Each register
(aka address) can be used for reading and writing.

Reading a controller reports the state of a button (1 = pressed, 0 = released).
Controller reports the state of 1 button at a time. To get the state of all
buttons, CPU has to read the controller register 8 times.

Order of reported buttons is from low bit to high bit in bitflags below.

CPU can change controller mode by writing to the controller register. Only the
first bit matters. There are 2 modes:
- strobe on: controller reports only button A every read
- strobe off: controller cycles through all buttons
*/

bitflags! {
       // See: https://www.nesdev.org/wiki/Controller_reading_code
       #[derive(Clone, Copy, Debug)]
       pub struct JoypadButton: u8 {
           const RIGHT             = 0b10000000;
           const LEFT              = 0b01000000;
           const DOWN              = 0b00100000;
           const UP                = 0b00010000;
           const START             = 0b00001000;
           const SELECT            = 0b00000100;
           const BUTTON_B          = 0b00000010;
           const BUTTON_A          = 0b00000001;
       }
}

/// Struct to represent a joypad
pub struct Joypad {
    strobe_is_on: bool,
    button_index: u8,
    button_status: JoypadButton,
}

impl Joypad {
    pub fn new() -> Self {
        Joypad {
            strobe_is_on: false,
            button_index: 0,
            button_status: JoypadButton::from_bits_truncate(0),
        }
    }

    /// Write to the joypad register
    pub fn write(&mut self, data: u8) {
        // Only the first bit is used
        self.strobe_is_on = data & 0b1 == 1;

        // If strobe is on, reset to button A
        if self.strobe_is_on {
            self.button_index = 0;
        }
    }

    // Read the joypad status, returning the state of the current button.
    // Next read will return the state of the next button in the cycle (if
    // strobe is on).
    pub fn read(&mut self) -> u8 {
        // Joypad always returns 1 after the 8 buttons
        if self.button_index > 7 {
            return 1;
        }

        // Get the state of the current button
        let res = (self.button_status.bits() & (1 << self.button_index)) >> self.button_index;

        // Advance to the next button (when strobe is not on)
        if !self.strobe_is_on && self.button_index <= 7 {
            self.button_index += 1;
        }

        res
    }

    /// Set the state of the button. This function is to be used by SDL3
    /// to connect actual user input with this virtual joypad.
    pub fn set_button_pressed_status(&mut self, button: JoypadButton, pressed: bool) {
        self.button_status.set(button, pressed);
    }
}
