use crate::{frame::Frame, pallette, ppu::NesPPU};

pub fn render(ppu: &NesPPU, frame: &mut Frame) {
    let bank = ppu.ctrl_reg.get_bank_base_addr();

    // The first name table for now
    for i in 0..960 {
        // just for now, lets use the first nametable
        let tile_n = ppu.vram[i] as u16; // Tile index from the nametable
        let tile_base = (bank + tile_n * 16) as usize;
        let tile = &ppu.chr_rom[tile_base..=tile_base + 15]; // the 16 bytes for each tile

        // Calculate coordinates of the tile on the screen
        // The screen is 32x30 tiles
        let tile_x = i % 32;
        let tile_y = i / 32;
        println!("{tile_x}, {tile_y}: {tile_n}");

        // TODO refactor later (maybe to a separate func?)
        for y in 0..=7 {
            let mut upper = tile[y];
            let mut lower = tile[y + 8];

            for x in (0..=7).rev() {
                let value = (1 & upper) << 1 | (1 & lower);
                upper = upper >> 1;
                lower = lower >> 1;
                let rgb = match value {
                    0 => pallette::SYSTEM_PALLETE[0x01],
                    1 => pallette::SYSTEM_PALLETE[0x23],
                    2 => pallette::SYSTEM_PALLETE[0x27],
                    3 => pallette::SYSTEM_PALLETE[0x30],
                    _ => panic!("can't be"),
                };

                frame.set_pixel(tile_x * 8 + x, tile_y * 8 + y, rgb)
            }
        }

        println!("{:?}", &ppu.vram[0..0x3c0]);
        // panic!();
    }
}
