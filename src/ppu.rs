use crate::rom::Mirroring;
use bitflags::{Flags, bitflags};

/*
PPU Memory Map:
[0x0000 - 0x1FFF]: CHR ROM
[0x2000 - 0x3EFF]: Name tables (VRAM)
[0x3F00 - 0x3FFF]: Pallette tables
[0x4000 - 0xFFFF]: Mirrors the above.
*/

/*
PPU register (mapped address in CPU memory map):
- Controller  (0x2000): Instruct PPU general logic flow
- Mask        (0x2001): Instruct PPU how to render graphic
- Status      (0x2002): Read-only for CPU to report PPU status
- OAM address (0x2003): Object Attribute Memory (sprites) address
- OAM data    (0x2004): Object Attribute Memory (sprites) data
- Scroll      (0x2005): Instruct PPU how to set viewport
- Address     (0x2006): PPU memory address (for CPU to access)
- Data        (0x2007): PPU memory data (to send to CPU)

=> These 8 registers are mirrored every 8 bytes from 0x2000 to 0x3FFF
in the CPU memory map.
=> Also: 0x4014 -> For fast copying of 256 bytes from CPU RAM to OAM

For example, if the CPU wants to access 0xABCD in PPU memory:
    LDA #$AB    // Load first address byte into register A
    STA $2006   // Store register A into 0x2006 (PPU address register)
    LDA #$CD    // Load second address byte into register A
    STA $2006   // Store register A into 0x2006 (again)

Then, to actually request the data:
    LDA $2007   // Store data from 0x2007 (PPU data register) to register A

But this is a dummy read because the PPU needs to actually fetch the data,
so the CPU needs to read 0x2007 one more time to get the requested data:
    LDA $2007   // Again

NOTE: This buffered reading behavior is specific only to ROM and RAM.
Reading palette data from $3F00-$3FFF works differently. The palette data
is placed immediately on the data bus, and hence no dummy read is required.

Also note that read/write to 0x2007 increments the PPU Address
(at 0x2006). The increment size is determined by the state of the
Control register (0x2000).
*/

// To represent the Address register (0x2006)
pub struct AddressRegisterPPU {
    value: (u8, u8),
    is_hi_byte: bool,
}

impl AddressRegisterPPU {
    pub fn new() -> Self {
        AddressRegisterPPU {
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

// Controller Register (0x2000)
bitflags! {

   // 7  bit  0
   // ---- ----
   // VPHB SINN
   // |||| ||||
   // |||| ||++- Base nametable address
   // |||| ||    (0 = $2000; 1 = $2400; 2 = $2800; 3 = $2C00)
   // |||| |+--- VRAM address increment per CPU read/write of PPUDATA
   // |||| |     (0: add 1, going across; 1: add 32, going down)
   // |||| +---- Sprite pattern table address for 8x8 sprites
   // ||||       (0: $0000; 1: $1000; ignored in 8x16 mode)
   // |||+------ Background pattern table address (0: $0000; 1: $1000)
   // ||+------- Sprite size (0: 8x8 pixels; 1: 8x16 pixels)
   // |+-------- PPU master/slave select
   // |          (0: read backdrop from EXT pins; 1: output color on EXT pins)
   // +--------- Generate an NMI at the start of the
   //            vertical blanking interval (0: off; 1: on)
   pub struct ControlRegisterPPU: u8 {
       const NAMETABLE1              = 0b00000001;
       const NAMETABLE2              = 0b00000010;
       const VRAM_ADD_INCREMENT      = 0b00000100;
       const SPRITE_PATTERN_ADDR     = 0b00001000;
       const BACKROUND_PATTERN_ADDR  = 0b00010000;
       const SPRITE_SIZE             = 0b00100000;
       const MASTER_SLAVE_SELECT     = 0b01000000;
       const GENERATE_NMI            = 0b10000000;
   }
}

impl ControlRegisterPPU {
    pub fn new() -> Self {
        ControlRegisterPPU::from_bits_truncate(0b0000_0000)
    }

    // Return the amount of address increment after each CPU read/write
    // for the PPU address register (0x2006) -> See explanation above.
    pub fn vram_addr_increment_amount(&self) -> u8 {
        if !self.contains(ControlRegisterPPU::VRAM_ADD_INCREMENT) {
            1
        } else {
            32
        }
    }

    pub fn update(&mut self, data: u8) {
        self.clear();
        self.insert(ControlRegisterPPU::from_bits_retain(data));
    }
}

pub struct NesPPU {
    pub chr_rom: Vec<u8>,         // Graphic data from ROM
    pub palette_table: [u8; 32],  // Internal memory for pallette tables
    pub vram: [u8; 2048],         // VRAM, 2 KiB
    pub oam_data: [u8; 256],      // Internal memory for sprite states
    pub mirroring: Mirroring,     // Should be provided by ROM
    addr_reg: AddressRegisterPPU, // PPU address register (0x2006)
    ctrl_reg: ControlRegisterPPU, // Control register (0x2000)
    internal_buffer: u8,          // See explanation above about read from CPU
}

impl NesPPU {
    // The 2 parameters are provided by the catridge/ROM, the other
    // fields of the struct are for the PPU's memory.
    pub fn new(chr_rom: Vec<u8>, mirroring: Mirroring) -> Self {
        NesPPU {
            chr_rom,
            palette_table: [0; 32],
            vram: [0; 2048],
            oam_data: [0; 256],
            mirroring,
            addr_reg: AddressRegisterPPU::new(),
            ctrl_reg: ControlRegisterPPU::new(),
            internal_buffer: 0,
        }
    }

    fn write_to_ppu_addr_reg(&mut self, value: u8) {
        self.addr_reg.update(value);
    }

    fn write_to_ppu_ctrl_reg(&mut self, value: u8) {
        self.ctrl_reg.update(value);
    }

    fn increment_vram_addr(&mut self) {
        self.addr_reg
            .increment(self.ctrl_reg.vram_addr_increment_amount());
    }

    fn read_data(&mut self) -> u8 {
        // Get the address from the address register, then increment
        let address = self.addr_reg.get();
        self.increment_vram_addr();

        match address {
            // Read from CHR ROM and RAM has the internal buffer behaviour
            0x0000..=0x1FFF => {
                // Read from CHR ROM
                let res = self.internal_buffer;
                self.internal_buffer = self.chr_rom[address as usize];
                res
            }

            0x2000..=0x2FFF => {
                // Read from RAM
                let res = self.internal_buffer;
                self.internal_buffer = self.vram[self.get_mirrored_vram_addr(address) as usize];
                res
            }

            0x3000..=0x3EFF => {
                panic!("Address {address} is within 0x3000..0x3EFF and not expected to be used.")
            }

            0x3F00..=0x3FFF => self.palette_table[(address - 0x3F00) as usize],

            _ => panic!("Unexpected access to mirrored space: {address}"),
        }
    }

    /* ABOUT MIRRORING:

    NES uses 1 KiB of VRAM to represent a single screen state.
    Having 2 KiB of VRAM onboard means that NES can keep a state of 2 screens.

    4 KiB of address space in PPU memory map is used for 2 KiB of VRAM.
    -> Mirroring:
    - Addresses of A and B in VRAM: 0x000..0x400 and 0x400..0x800.
    - After subtracting the 0x2000 from the address range below, we will need to
    calculate the block (A or B) an address should be in, based on:

        Horizontal:
            [ A: 0x2000..0x2400 (0) ] [ a: 0x2400..0x2800 (1) ]
            [ B: 0x2800..0x2C00 (2) ] [ b: 0x2C00..0x3000 (3) ]

        Vertical:
            [ A: 0x2000..0x2400 (0) ] [ B: 0x2400..0x2800 (1) ]
            [ a: 0x2800..0x2C00 (2) ] [ b: 0x2C00..0x3000 (3) ]

    NOTE:
    - a, b are mirrors of A, B
    - Format above: [ name: range (name table index) ]
    - [0x3000..=0x3EFF] is a mirror of [0x2000..=0x2EFF].
    */
    pub fn get_mirrored_vram_addr(&self, addr: u16) -> u16 {
        // Mirror down 0x3000-0x3EFF to 0x2000 - 0x2EFF
        let mirrored_vram = addr & 0x2FFF;

        // Convert to vram index (bc vram address starts at 0x2000)
        let vram_index = mirrored_vram - 0x2000;

        // Convert to name table index (aka which of the 4 blocks A, a, B, b)
        let name_table = vram_index / 0x400;

        // Convert to VRAM addresses of A and B as noted above
        match (&self.mirroring, name_table) {
            // Horizontal a -> Map to A
            (Mirroring::Horizontal, 1) => vram_index - 0x400,

            // Horizontal B -> Map to range of B in VRAM
            (Mirroring::Horizontal, 2) => vram_index - 0x400,

            // Horizontal b -> Map to same range as B
            (Mirroring::Horizontal, 3) => vram_index - 0x800,
            
            // Vertical a, b -> Map to A, B
            (Mirroring::Vertical, 2) | (Mirroring::Vertical, 3) => vram_index - 0x800,

            // Name table index 0 -> Block A always
            _ => vram_index,
        }
    }
}
