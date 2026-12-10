use crate::{ppu::NesPPU, render::frame::Frame};

pub mod frame;
pub mod palette;

/// Render the current screen to a Frame struct.
///
/// **HOW RENDERING WORKS:**
///
/// 3 memory sections responsible for background rendering:
/// - Pattern table - Aka 1 of the 2 banks from CHR ROM
/// - Nametable - The frame data stored in the 2 KiB VRAM, prepared by the CPU
/// - Palette table - To provide the actual colors, stored in internal PPU memory
///
/// The background is 32x30 tiles, each tile is 8x8 and made from a tile in 1 of the
/// tile banks. Thus, each frame is 32x30=960 tiles, with 1 byte for each tile.
///
/// 64 bytes are used to specify the palette, so 1 frame is 960 + 64 = 1024 bytes.
/// VRAM has 2 KiB, so it can hold 2 frames/nametables. Which frame to be displayed
/// is determined by bit 0 and bit 1 of the PPU control register.
///
/// To draw the current background:
/// 1. Determine which frame/nametable should be used.
/// 2. Determine which CHR ROM bank should be used for background tiles (by reading
/// bit 4 from the PPU control register ~ `get_bg_bank_base_addr()` function).
/// 3. Read 960 bytes from the specified nametable/frame and draw on the screen.
pub fn render(ppu: &NesPPU, frame: &mut Frame) {
    let bank = ppu.ctrl_reg.get_bg_bank_base_addr();

    // The first name table for now
    for i in 0..960 {
        // Tile index from the nametable/frame in VRAM
        let tile_n = ppu.vram[i] as u16;

        // Calculate tile coordinates on the 32x30-tile screen
        let tile_x = i % 32;
        let tile_y = i / 32;

        // Get the palette and color set
        let palette = bg_pallette(ppu, tile_x, tile_y);
        let colors = [
            palette::SYSTEM_PALLETE[ppu.palette_table[0] as usize],
            palette::SYSTEM_PALLETE[palette[1] as usize],
            palette::SYSTEM_PALLETE[palette[2] as usize],
            palette::SYSTEM_PALLETE[palette[3] as usize],
        ];

        // Render the tile (`* 8` because each tile is 8x8 pixels and we need pixel coordinates)
        render_one_tile(&ppu.chr_rom, frame, tile_x * 8, tile_y * 8, tile_n, bank, &colors);
    }
}

/*
8 KiB in [0x0000..0x2000] on PPU is for CHR ROM, containing tiles that will
be combined to make background and sprites.

1 tile = 8x8 pixel image, each pixel can have 1 of 4 colors (0b00 -> 0b11).
For sprite tile, one of the color is transparent (0b00). Each tile is
8x8x2 = 128 bits => 8 KiB = 512 tiles, divided into 2 banks.

The tile data (contained in CHR ROM) does not contain the actual colors but
only color indices (0b00 -> 0b11). The actual colors are taken from a
pallette table.

Each tile is represented in 16 bytes. Each pixel row is encoded using the 2 bytes
that are 8 bytes apart. For example, 8 pixels on row 1 are encoded in byte 0
and byte 8; the first pixel of row 1 is encoded in the first bit of byte 0 and
the first bit of byte 8 (higher byte = high bit).
*/

/// Render one tile on the screen given the coordinates the tile should be on the screen
/// - `tile_x`, `tile_y`: The coordinate of the top-left pixel of the tile
/// on the screen.
/// - `tile_n`: The index of the tile pattern from CHR ROM bank
/// - `bank`: The base address of the CHR ROM bank to calculate the tile pattern
/// address in the CHR ROM
pub fn render_one_tile(
    chr_rom: &Vec<u8>,
    frame: &mut Frame,
    tile_x: usize,
    tile_y: usize,
    tile_n: u16,
    bank: u16,
    colors: &[(u8, u8, u8); 4],
) {
    // Get the tile pattern for the current tile
    let tile_base = (bank + tile_n * 16) as usize;
    let tile = &chr_rom[tile_base..=tile_base + 15]; // the 16 bytes for tile pattern

    // For each row of pixel in the tile
    for y in 0..=7 {
        // The 2 bytes that represent this row (see the explanation above this function)
        let upper = tile[y + 8];
        let lower = tile[y];

        // For each pixel in the current row
        for x in 0..=7 {
            // In a byte: bit 7, bit 6, ..., bit 0
            // To pixel: pixel 0, pixel 1, ..., pixel 7
            let bit_idx = 7 - x;
            let value = (1 & (upper >> bit_idx)) << 1 | (1 & (lower >> bit_idx));

            // Calculate pixel coordinates from tile coordinates
            // Due to the way it is constructed, value can only be 0 -> 3.
            frame.set_pixel(tile_x + x, tile_y + y, colors[value as usize]);
        }
    }
}

fn bg_pallette(ppu: &NesPPU, tile_column: usize, tile_row: usize) -> [u8; 4] {
    let attr_table_idx = tile_row / 4 * 8 + tile_column / 4;
    let attr_byte = ppu.vram[0x3c0 + attr_table_idx]; // note: still using hardcoded first nametable

    let pallet_idx = match (tile_column % 4 / 2, tile_row % 4 / 2) {
        (0, 0) => attr_byte & 0b11,
        (1, 0) => (attr_byte >> 2) & 0b11,
        (0, 1) => (attr_byte >> 4) & 0b11,
        (1, 1) => (attr_byte >> 6) & 0b11,
        (_, _) => panic!("should not happen"),
    };

    let pallete_start: usize = 1 + (pallet_idx as usize) * 4;
    [
        ppu.palette_table[0],
        ppu.palette_table[pallete_start],
        ppu.palette_table[pallete_start + 1],
        ppu.palette_table[pallete_start + 2],
    ]
}
