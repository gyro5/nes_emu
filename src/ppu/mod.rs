pub mod ppu_addr_reg;
pub mod ppu_ctrl_reg;
pub mod ppu_mask_reg;
pub mod ppu_scroll_reg;
pub mod ppu_status_reg;

use crate::ppu::ppu_addr_reg::AddressRegister;
use crate::ppu::ppu_ctrl_reg::ControlRegister;
use crate::ppu::ppu_mask_reg::MaskRegister;
use crate::ppu::ppu_scroll_reg::ScrollRegister;
use crate::ppu::ppu_status_reg::StatusRegister;
use crate::rom::Mirroring;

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

pub trait PPU {
    fn write_to_ctrl(&mut self, value: u8);
    fn write_to_mask(&mut self, value: u8);
    fn read_status(&mut self) -> u8;
    fn write_to_oam_addr(&mut self, value: u8);
    fn write_to_oam_data(&mut self, value: u8);
    fn read_oam_data(&self) -> u8;
    fn write_to_scroll(&mut self, value: u8);
    fn write_to_ppu_addr(&mut self, value: u8);
    fn write_to_data(&mut self, value: u8);
    fn read_data(&mut self) -> u8;
    fn write_oam_dma(&mut self, values: &[u8; 256]);
}

pub struct NesPPU {
    pub chr_rom: Vec<u8>,     // Graphic data from ROM
    pub mirroring: Mirroring, // Should be provided by ROM

    pub ctrl_reg: ControlRegister, // Control register (0x2000)
    mask_reg: MaskRegister,        // PPU mask register (0x2001)
    stat_reg: StatusRegister,      // PPU status register (0x2002)
    pub scrl_reg: ScrollRegister,  // PPU scroll register (ox2005)
    addr_reg: AddressRegister,     // PPU address register (0x2006)
    pub vram: [u8; 2048],          // VRAM, 2 KiB

    pub oam_addr: u8,
    pub oam_data: [u8; 256],     // Internal memory for sprite states
    pub palette_table: [u8; 32], // Internal memory for pallette tables

    internal_buffer: u8, // See explanation above about read from CPU
    scanline: u16,
    cycles: usize,
    pub nmi_interrupt: Option<u8>,

    // For sprite 0 hit detection
    sprite_0_first_opaque_x: u16,
    sprite_0_first_opaque_y: u16,

    // To check when scroll change between scanlines of same frame
    prev_scroll_x: u8,
    pub prev_scroll_x_save: u8,
    pub split_scanline: u16,
}

impl NesPPU {
    // The 2 parameters are provided by the catridge/ROM, the other
    // fields of the struct are for the PPU's memory.
    pub fn new(chr_rom: Vec<u8>, mirroring: Mirroring) -> Self {
        NesPPU {
            chr_rom,
            mirroring,
            ctrl_reg: ControlRegister::new(),
            mask_reg: MaskRegister::new(),
            stat_reg: StatusRegister::new(),
            scrl_reg: ScrollRegister::new(),
            addr_reg: AddressRegister::new(),
            vram: [0; 2048],
            oam_addr: 0,
            oam_data: [0; 256],
            palette_table: [0; 32],
            internal_buffer: 0,
            scanline: 0,
            cycles: 0,
            nmi_interrupt: None,
            sprite_0_first_opaque_x: 0,
            sprite_0_first_opaque_y: 0,
            prev_scroll_x: 0,
            prev_scroll_x_save: 0,
            split_scanline: 0,
        }
    }

    /// Create a new PPU struct with an empty ROM (for testing)
    pub fn new_empty_rom() -> Self {
        NesPPU::new(vec![0; 2048], Mirroring::Horizontal)
    }

    /// Increment the PPU address register by the amount specified in the control register.
    fn increment_vram_addr(&mut self) {
        self.addr_reg
            .increment(self.ctrl_reg.vram_addr_increment_amount());
    }

    /// ABOUT MIRRORING:
    ///
    /// NES uses 1 KiB of VRAM to represent a single screen state.
    /// Having 2 KiB of VRAM onboard means that NES can keep a state of 2 screens.
    ///
    /// 4 KiB of address space in PPU memory map is used for 2 KiB of VRAM.
    /// -> Mirroring:
    /// - Addresses of A and B in VRAM: 0x000..0x400 and 0x400..0x800.
    /// - After subtracting the 0x2000 from the address range below, we will need to
    /// calculate the block (A or B) an address should be in, based on:
    ///
    /// ```
    ///     Horizontal:
    ///         [ A: 0x2000..0x2400 (0) ] [ a: 0x2400..0x2800 (1) ]
    ///         [ B: 0x2800..0x2C00 (2) ] [ b: 0x2C00..0x3000 (3) ]
    ///
    ///     Vertical:
    ///         [ A: 0x2000..0x2400 (0) ] [ B: 0x2400..0x2800 (1) ]
    ///         [ a: 0x2800..0x2C00 (2) ] [ b: 0x2C00..0x3000 (3) ]
    /// ```
    ///
    /// NOTE:
    /// - a, b are mirrors of A, B
    /// - Format above: `[ name: range (name table index) ]`
    /// - `[0x3000..=0x3EFF]` is a mirror of `[0x2000..=0x2EFF]`.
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

    /// Keep track of the PPU cycles and calculate which scanline should be drawn
    /// by saving in the PPU struct. Once the current frame is done, trigger NMI.
    /// Return true if a new frame will be rendered the next time the PPU run,
    /// return false if the PPU is still drawing the current frame.
    ///
    /// Note: the whole point of this function is to keep track of when the frame is
    /// done being prepared by the CPU in the VRAM, and then it will allow the PPU
    /// to trigger NMI. Triggered NMI will cause the tick() function of bus to
    /// actually call the gameloop_callback() function, which will handle graphics
    /// and user control.
    pub fn tick(&mut self, cycles: u8) -> bool {
        // Advance PPU cycle
        self.cycles += cycles as usize;

        // 341 PPU cycles to render each scanline
        if self.cycles >= 341 {
            // Sprite 0 has been hit on the current scanline
            if self.is_sprite_0_hit(self.cycles) {
                self.stat_reg.set_sprite_zero_hit(true);
            }

            // Reset the cycles and increment the scanline count
            self.cycles -= 341;
            self.scanline += 1;

            // Trigger NMI (Non-Maskable Interrupt) at the 241th scanline
            // (one line under the visible area)
            if self.scanline == 241 {
                self.stat_reg.set_vblank_status(true);
                self.stat_reg.set_sprite_zero_hit(false);

                // If NMI interrupt is enabled (via the PPU control register)
                if self.ctrl_reg.generate_vblank_nmi() {
                    self.nmi_interrupt = Some(1);
                }
            }
            // Reset scanline to 0 after line 261 (aka new frame)
            else if self.scanline > 261 {
                self.scanline = 0;
                self.split_scanline = 0;
                self.prev_scroll_x_save = 0;
                self.prev_scroll_x = self.scrl_reg.scroll_x;
                self.nmi_interrupt = None;
                self.stat_reg.set_sprite_zero_hit(false);
                self.stat_reg.reset_vblank_status();
                return true;
            }
            // Visible scanlines (all others)
            else {
                if self.prev_scroll_x != self.scrl_reg.scroll_x {
                    // Scroll x changed!
                    self.split_scanline = self.scanline;
                    self.prev_scroll_x_save = self.prev_scroll_x;
                }
                self.prev_scroll_x = self.scrl_reg.scroll_x;
            }
        }

        return false;
    }

    /// Return true if top-left-most opaque pixel of sprite 0
    /// hits the current scanline and dot on that scanline.
    fn is_sprite_0_hit(&self, cycle: usize) -> bool {
        // y of sprite 0 touches scanline, on this scanline x cycle (x dots)
        // has passed, and sprites are being shown on screen
        (self.sprite_0_first_opaque_y == self.scanline)
            && (self.sprite_0_first_opaque_x as usize) < cycle
            && self.mask_reg.show_sprites()
    }

    // TODO add comment explain
    fn cache_sprite_0_first_opaque(&mut self) {
        // Bytes 0 and 3 are the coordinates of sprite 0
        let tile_y = self.oam_data[0] as u16;
        let tile_x = self.oam_data[3] as u16;

        // Byte 1: index of the tile pattern in the CHR ROM bank
        let tile_idx = self.oam_data[1] as u16;

        // Byte 2: attributes
        let byte2 = self.oam_data[2];
        let flip_vertical = byte2 >> 7 & 1 == 1;
        let flip_horizontal = byte2 >> 6 & 1 == 1;
        let bank_base = self.ctrl_reg.get_sprite_bank_base_addr();

        let tile_base = (bank_base + tile_idx * 16) as usize; // 16 byte per tile
        let tile = &self.chr_rom[tile_base..=tile_base + 15];

        // Bottom-right pixel
        let mut min_pixel_x = tile_x + 7;
        let mut min_pixel_y = tile_y + 7;

        // For each row of pixel
        for y in 0..=7_u16 {
            let upper = tile[y as usize + 8];
            let lower = tile[y as usize];

            // For each pixel
            for x in 0..=7 {
                // In a byte: bit 7, bit 6, ..., bit 0
                // To pixel: pixel 0, pixel 1, ..., pixel 7
                let bit_idx = 7 - x;
                let value = (1 & (upper >> bit_idx)) << 1 | (1 & (lower >> bit_idx));

                // 0b00 -> Skip because the pixel should be transparent
                if value == 0b00 {
                    continue;
                } else {
                    // Opaque pixel: Calculate its true screen coordinates
                    let (pixel_x, pixel_y) = match (flip_horizontal, flip_vertical) {
                        (false, false) => (tile_x + x, tile_y + y),
                        (true, false) => (tile_x + 7 - x, tile_y + y),
                        (false, true) => (tile_x + x, tile_y + 7 - y),
                        (true, true) => (tile_x + 7 - x, tile_y + 7 - y),
                    };
                    min_pixel_x = min_pixel_x.min(pixel_x);
                    min_pixel_y = min_pixel_y.min(pixel_y);
                }
            }
        }

        // Cache the top-most opaque pixel of sprite 0
        self.sprite_0_first_opaque_x = min_pixel_x;
        self.sprite_0_first_opaque_y = min_pixel_y;
    }

    /// Return the 4 colors used for a tile, given its x and y coordinates on a 32x30-tile
    /// screen. Each color is returned as an index to the system color table (`palette.rs`).
    ///
    /// NES uses internal PPU memory to store 8 palette tables (4 for background, 4 for sprite).
    /// Each palette table has 3 colors (for 0b01 to 0b11), 0b00 uses universal background color
    /// at 0x3F00 for background and transparent for sprite.
    ///
    /// Each tile on the screen is drawn using 1 palette table. For background tiles, the last 64
    /// bytes of each nametable/frame (called attribute table) are used to assign palette to tiles.
    ///
    /// In particular:
    /// - A byte in the attr table controls the palettes for a block of 4x4 tiles.
    /// - Each group of 2 bits in that byte specifies the palette for a quarter corner (2x2 tile).
    ///   For example:
    ///   ```
    ///   0bXXYYZZWW (4 pairs of bit) -> [W][W] | [Z][Z]
    ///                                  [W][W] | [Z][Z]
    ///                                  -------+-------
    ///                                  [Y][Y] | [X][X]
    ///                                  [Y][Y] | [X][X]
    ///   ```
    ///
    /// - Each 2 bit is an index (from 0 to 3) into an array of 4 background palettes.
    /// Each background palette is a group of 4 colors, but the first one is unused
    /// (the default background color is used instead).
    ///
    /// See: https://www.nesdev.org/wiki/PPU_palettes#Palette_RAM. (As we can see in
    /// this link, there are 13 usable background colors and 12 usable sprite colors,
    /// for a total of 25 colors on the screen).
    ///
    /// 64 attr bytes -> 8x8 bytes * 4x4 tiles per byte => 32x32 tiles (2 extra row as 32x30 tiles
    /// on screen only).
    pub fn background_palette(&self, tile_x: usize, tile_y: usize, attr_table: &[u8]) -> [u8; 4] {
        // Coordinates of the attr byte in the 8x8 mapping as described above.
        let attr_x = tile_x / 4;
        let attr_y = tile_y / 4;

        // Calculate 1D index from 2D indices and get the actual attr byte
        let attr_table_idx = attr_y * 8 + attr_x;
        let attr_byte = attr_table[attr_table_idx];

        // Calculate which of the 4 quarters (X, Y, Z, W as shown above) the tile belongs to
        // and get the corresponding palette table index.
        // `% 4` to get the coordinates of the tile within the 4x4 tile block.
        // `/ 2` to get the quarter that the tile belongs to.
        let pallet_idx = match (tile_x % 4 / 2, tile_y % 4 / 2) {
            (0, 0) => attr_byte & 0b11,        // W
            (1, 0) => (attr_byte >> 2) & 0b11, // Z
            (0, 1) => (attr_byte >> 4) & 0b11, // Y
            (1, 1) => (attr_byte >> 6) & 0b11, // X
            (_, _) => panic!("should not happen"),
        };

        // See: https://www.nesdev.org/wiki/PPU_palettes#Palette_RAM
        let pallete_start = pallet_idx as usize * 4;
        [
            self.palette_table[0], // Default background color
            self.palette_table[pallete_start + 1],
            self.palette_table[pallete_start + 2],
            self.palette_table[pallete_start + 3],
        ]
    }

    /// Return the 4 colors used for a sprite tile, given the palette index in the palette
    /// table. Each color is returned as an index to the system color table (`palette.rs`).
    pub fn sprite_palette(&self, pallete_idx: u8) -> [u8; 4] {
        // See: https://www.nesdev.org/wiki/PPU_palettes#Palette_RAM
        // Because Sprite pallete starts at 0x3F10
        let start = 0x10 + (pallete_idx * 4) as usize;
        [
            0, // Will not be used
            self.palette_table[start + 1],
            self.palette_table[start + 2],
            self.palette_table[start + 3],
        ]
    }
}

impl PPU for NesPPU {
    /// Read and return a byte from the PPU memory using the address stored in the PPU's
    /// address register, then store the result in the internal buffer and return.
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

    /// Write a byte to the PPU memory using the address stored
    /// in the PPU's address register (write to vram or palette table).
    fn write_to_data(&mut self, value: u8) {
        let address = self.addr_reg.get();

        match address {
            // CHR ROM address range
            0x0000..=0x1FFF => println!("attempt to write to CHR ROM at {address}"),

            // VRAM range
            0x2000..=0x2FFF => {
                self.vram[self.get_mirrored_vram_addr(address) as usize] = value;
            }

            // Unused address
            0x3000..=0x3EFF => unimplemented!("address {address} shouldn't be used"),

            // Addresses 3F10,3F14,3F18,3F1C are mirrors of 3F00,3F04,3F08,3F0C
            0x3F10 | 0x3F14 | 0x3F18 | 0x3F1c => {
                let addr_mirror = address - 0x10;
                self.palette_table[(addr_mirror - 0x3F00) as usize] = value;
            }

            // Palette table address range
            0x3f00..=0x3fff => {
                self.palette_table[(address - 0x3F00) as usize] = value;
            }

            _ => panic!("unexpected access to mirrored space {address}"),
        }

        self.increment_vram_addr();
    }

    /// Write a value to the Address register of the PPU
    fn write_to_ppu_addr(&mut self, value: u8) {
        self.addr_reg.update(value);
    }

    /// Write a value to the Control register of the PPU
    fn write_to_ctrl(&mut self, value: u8) {
        let prev_nmi_status = self.ctrl_reg.generate_vblank_nmi();
        self.ctrl_reg.update(value);

        // Trigger interrupt if PPU is in VBLANK (via status register)
        // and "Generate NMI" bit in control register is updated from 0 to 1.
        if !prev_nmi_status && self.ctrl_reg.generate_vblank_nmi() && self.stat_reg.is_in_vblank() {
            self.nmi_interrupt = Some(1);
        }
    }

    /// Update the PPU mask register
    fn write_to_mask(&mut self, value: u8) {
        self.mask_reg.update(value);
    }

    /// Read the PPU status register. Note that this has side effects.
    /// See: https://www.nesdev.org/wiki/PPU_registers
    fn read_status(&mut self) -> u8 {
        let data = self.stat_reg.snapshot();

        // This is because reading PPU status causes it to reset VBLANK,
        // address latch, and scroll latch.
        self.stat_reg.reset_vblank_status();
        self.addr_reg.reset_latch();
        self.scrl_reg.reset_latch();

        data
    }

    /// Update the PPU OAM address register
    fn write_to_oam_addr(&mut self, value: u8) {
        self.oam_addr = value;
    }

    /// Write to the PPU OAM memory and increment the OAM address register
    /// (OAM is the memory buffer for sprites)
    fn write_to_oam_data(&mut self, value: u8) {
        self.oam_data[self.oam_addr as usize] = value;

        // Update sprite 0 cache
        if self.oam_addr <= 3 {
            self.cache_sprite_0_first_opaque();
        }

        self.oam_addr = self.oam_addr.wrapping_add(1);
    }

    /// Return the value of the OAM byte at the current OAM address
    fn read_oam_data(&self) -> u8 {
        self.oam_data[self.oam_addr as usize]
    }

    /// Write to the PPU scroll register
    fn write_to_scroll(&mut self, value: u8) {
        self.scrl_reg.write(value);
    }

    /// Perform a DMA write to OAM buffer, starting from address in
    /// the OAM address register (ie. write 256 bytes to OAM buffer directly).
    /// This is for the CPU to do bulk update for the OAM table.
    fn write_oam_dma(&mut self, values: &[u8; 256]) {
        for &byte in values.iter() {
            self.oam_data[self.oam_addr as usize] = byte;
            self.oam_addr = self.oam_addr.wrapping_add(1);
        }

        // Update sprite 0 cache once after DMA
        self.cache_sprite_0_first_opaque();
    }
}

#[cfg(test)]
pub mod test {
    use super::*;

    #[test]
    fn test_ppu_vram_writes() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ppu_addr(0x23);
        ppu.write_to_ppu_addr(0x05);
        ppu.write_to_data(0x66);

        assert_eq!(ppu.vram[0x0305], 0x66);
    }

    #[test]
    fn test_ppu_vram_reads() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ctrl(0);
        ppu.vram[0x0305] = 0x66;

        ppu.write_to_ppu_addr(0x23);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load_into_buffer
        assert_eq!(ppu.addr_reg.get(), 0x2306);
        assert_eq!(ppu.read_data(), 0x66);
    }

    #[test]
    fn test_ppu_vram_reads_cross_page() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ctrl(0);
        ppu.vram[0x01ff] = 0x66;
        ppu.vram[0x0200] = 0x77;

        ppu.write_to_ppu_addr(0x21);
        ppu.write_to_ppu_addr(0xff);

        ppu.read_data(); //load_into_buffer
        assert_eq!(ppu.read_data(), 0x66);
        assert_eq!(ppu.read_data(), 0x77);
    }

    #[test]
    fn test_ppu_vram_reads_step_32() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ctrl(0b100);
        ppu.vram[0x01ff] = 0x66;
        ppu.vram[0x01ff + 32] = 0x77;
        ppu.vram[0x01ff + 64] = 0x88;

        ppu.write_to_ppu_addr(0x21);
        ppu.write_to_ppu_addr(0xff);

        ppu.read_data(); //load_into_buffer
        assert_eq!(ppu.read_data(), 0x66);
        assert_eq!(ppu.read_data(), 0x77);
        assert_eq!(ppu.read_data(), 0x88);
    }

    // Horizontal: https://wiki.nesdev.com/w/index.php/Mirroring
    //   [0x2000 A ] [0x2400 a ]
    //   [0x2800 B ] [0x2C00 b ]
    #[test]
    fn test_vram_horizontal_mirror() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ppu_addr(0x24);
        ppu.write_to_ppu_addr(0x05);

        ppu.write_to_data(0x66); //write to a

        ppu.write_to_ppu_addr(0x28);
        ppu.write_to_ppu_addr(0x05);

        ppu.write_to_data(0x77); //write to B

        ppu.write_to_ppu_addr(0x20);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load into buffer
        assert_eq!(ppu.read_data(), 0x66); //read from A

        ppu.write_to_ppu_addr(0x2C);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load into buffer
        assert_eq!(ppu.read_data(), 0x77); //read from b
    }

    // Vertical: https://wiki.nesdev.com/w/index.php/Mirroring
    //   [0x2000 A ] [0x2400 B ]
    //   [0x2800 a ] [0x2C00 b ]
    #[test]
    fn test_vram_vertical_mirror() {
        let mut ppu = NesPPU::new(vec![0; 2048], Mirroring::Vertical);

        ppu.write_to_ppu_addr(0x20);
        ppu.write_to_ppu_addr(0x05);

        ppu.write_to_data(0x66); //write to A

        ppu.write_to_ppu_addr(0x2C);
        ppu.write_to_ppu_addr(0x05);

        ppu.write_to_data(0x77); //write to b

        ppu.write_to_ppu_addr(0x28);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load into buffer
        assert_eq!(ppu.read_data(), 0x66); //read from a

        ppu.write_to_ppu_addr(0x24);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load into buffer
        assert_eq!(ppu.read_data(), 0x77); //read from B
    }

    #[test]
    fn test_read_status_resets_latch() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.vram[0x0305] = 0x66;

        ppu.write_to_ppu_addr(0x21);
        ppu.write_to_ppu_addr(0x23);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load_into_buffer
        assert_ne!(ppu.read_data(), 0x66);

        ppu.read_status();

        ppu.write_to_ppu_addr(0x23);
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load_into_buffer
        assert_eq!(ppu.read_data(), 0x66);
    }

    #[test]
    fn test_ppu_vram_mirroring() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_ctrl(0);
        ppu.vram[0x0305] = 0x66;

        ppu.write_to_ppu_addr(0x63); //0x6305 -> 0x2305
        ppu.write_to_ppu_addr(0x05);

        ppu.read_data(); //load into_buffer
        assert_eq!(ppu.read_data(), 0x66);
        // assert_eq!(ppu.addr.read(), 0x0306)
    }

    #[test]
    fn test_read_status_resets_vblank() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.stat_reg.set_vblank_status(true);

        let status = ppu.read_status();

        assert_eq!(status >> 7, 1);
        assert_eq!(ppu.stat_reg.snapshot() >> 7, 0);
    }

    #[test]
    fn test_oam_read_write() {
        let mut ppu = NesPPU::new_empty_rom();
        ppu.write_to_oam_addr(0x10);
        ppu.write_to_oam_data(0x66);
        ppu.write_to_oam_data(0x77);

        ppu.write_to_oam_addr(0x10);
        assert_eq!(ppu.read_oam_data(), 0x66);

        ppu.write_to_oam_addr(0x11);
        assert_eq!(ppu.read_oam_data(), 0x77);
    }

    #[test]
    fn test_oam_dma() {
        let mut ppu = NesPPU::new_empty_rom();

        let mut data = [0x66; 256];
        data[0] = 0x77;
        data[255] = 0x88;

        ppu.write_to_oam_addr(0x10);
        ppu.write_oam_dma(&data);

        ppu.write_to_oam_addr(0xf); //wrap around
        assert_eq!(ppu.read_oam_data(), 0x88);

        ppu.write_to_oam_addr(0x10);
        assert_eq!(ppu.read_oam_data(), 0x77);

        ppu.write_to_oam_addr(0x11);
        assert_eq!(ppu.read_oam_data(), 0x66);
    }
}
