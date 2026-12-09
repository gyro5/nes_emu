use crate::{ppu::NesPPU, render::frame::Frame};

pub mod frame;
pub mod pallette;

pub fn render(ppu: &NesPPU, frame: &mut Frame) {
    let bank = ppu.ctrl_reg.get_bank_base_addr();

    // The first name table for now
    for i in 0..960 {
        // TODO refactor into a tile_rendering function
        // just for now, lets use the first nametable
        let tile_n = ppu.vram[i] as u16; // Tile index from the nametable
        let tile_base = (bank + tile_n * 16) as usize;
        let tile = &ppu.chr_rom[tile_base..=tile_base + 15]; // the 16 bytes for each tile

        // Calculate coordinates of the tile on the screen
        // The screen is 32x30 tiles
        let tile_x = i % 32;
        let tile_y = i / 32;
        let palette = bg_pallette(ppu, tile_x, tile_y);

        // TODO refactor later (maybe to a separate func?)
        for y in 0..=7 {
            let mut upper = tile[y];
            let mut lower = tile[y + 8];

            for x in (0..=7).rev() {
                let value = (1 & lower) << 1 | (1 & upper);
                upper = upper >> 1;
                lower = lower >> 1;
                let rgb = match value {
                    0 => pallette::SYSTEM_PALLETE[ppu.palette_table[0] as usize],
                    1 => pallette::SYSTEM_PALLETE[palette[1] as usize],
                    2 => pallette::SYSTEM_PALLETE[palette[2] as usize],
                    3 => pallette::SYSTEM_PALLETE[palette[3] as usize],
                    _ => panic!("can't be"),
                };
                frame.set_pixel(tile_x * 8 + x, tile_y * 8 + y, rgb)
            }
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
