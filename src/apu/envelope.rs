#[derive(Debug)]
pub struct Envelope {
    start_flag: bool,
    loop_flag: bool,
    constant_vol_flag: bool,
    v_value: u8,
    divider_timer: u8,
    decay_counter: u8,
}

impl Envelope {
    pub fn new() -> Self {
        Envelope {
            start_flag: false,
            loop_flag: false,
            constant_vol_flag: false,
            v_value: 0,
            divider_timer: 0,
            decay_counter: 0,
        }
    }

    pub fn set_loop_flag(&mut self, value: bool) {
        self.loop_flag = value;
    }

    pub fn set_constant_vol_flag(&mut self, value: bool) {
        self.constant_vol_flag = value;
    }

    /// Envelop start flag is set by writing byte 4 of pulse/noise channel.
    /// Can only set, cannot clear (it auto-clear itself).
    pub fn set_start_flag(&mut self) {
        self.start_flag = true;
    }

    pub fn set_v_value(&mut self, value: u8) {
        self.v_value = value;
    }

    /// Clock the envelope and advance its counter. This is to be called at quarter
    /// frame frequency (ie. 240 Hz).
    pub fn clock(&mut self) {
        // Ref: https://www.nesdev.org/wiki/APU_Envelope

        // Start flag is set => Clear start flag, load decay counter & diviver
        if self.start_flag {
            self.start_flag = false;
            self.decay_counter = 15;
            self.divider_timer = self.v_value;
        }
        // Start flag is clear => Clock the divider
        else {
            if self.divider_timer == 0 {
                // Reload divider
                self.divider_timer = self.v_value;

                // Clock the decay counter
                if self.decay_counter == 0 {
                    if self.loop_flag {
                        // Reload decay counter when looping
                        self.decay_counter = 15;
                    }
                } else {
                    self.decay_counter -= 1;
                }
            } else {
                self.divider_timer -= 1;
            }
        }
    }

    pub fn get_one_sample(&self) -> u8 {
        if self.constant_vol_flag {
            self.v_value
        } else {
            self.decay_counter
        }
    }
}
