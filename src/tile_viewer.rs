use sdl3::{event::Event, keyboard::Keycode, pixels::PixelFormat, render};

use crate::rom::Rom;
use crate::{render::frame::Frame, render::pallette};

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
the first bit of byte 8.
*/

pub enum Bank {
    Left,
    Right,
}

fn show_tile_bank(chr_rom: &Vec<u8>, bank: Bank) -> Frame {
    let bank_idx = match bank {
        Bank::Left => 0,
        Bank::Right => 1,
    };

    let mut frame = Frame::new();
    let mut tile_y = 0;
    let mut tile_x = 0;
    let bank_base = (bank_idx * 0x1000) as usize;

    for tile_n in 0..255 {
        // 20 tiles per row
        if tile_n != 0 && tile_n % 20 == 0 {
            tile_y += 10;
            tile_x = 0;
        }

        // The 16 bytes representing a tile
        let tile_base = bank_base + tile_n * 16;
        let tile = &chr_rom[tile_base..=(tile_base + 15)];

        // See explanation above for how tile works
        // For each of the 8 rows in the tile
        for y in 0..=7 {
            // Get the 2 bytes that represent the row
            let upper = tile[y];
            let lower = tile[y + 8];

            // For each pixel in the current row
            for x in 0..=7 {
                // In a byte: bit 7, bit 6, ..., bit 0
                // To pixel: pixel 0, pixel 1, ..., pixel 7
                let bit_idx = 7 - x;
                let value = (1 & (upper >> bit_idx)) << 1 | (1 & (lower >> bit_idx));

                // Match the color index with some prechosen colors
                let rgb = match value {
                    0 => pallette::SYSTEM_PALLETE[0x01],
                    1 => pallette::SYSTEM_PALLETE[0x23],
                    2 => pallette::SYSTEM_PALLETE[0x27],
                    3 => pallette::SYSTEM_PALLETE[0x30],
                    _ => panic!("Shouldn't happen: invalid color index"),
                };
                frame.set_pixel(tile_x + x, tile_y + y, rgb)
            }
        }

        tile_x += 10;
    }
    frame
}

pub fn run(input_file_path: &str, bank: Bank) {
    // Set up SDL3 (following the example in the docs)
    let sld_context = sdl3::init().unwrap();

    // Get the video subsystem to use graphic functionality
    let video_subsystem = sld_context.video().unwrap();

    // Get an eventpump
    let mut event_pump = sld_context.event_pump().unwrap();

    // Create a window
    let window = video_subsystem
        .window("Tile viewer", 256 * 3, 240 * 3)
        .build()
        .unwrap();

    // Create a canvas to be able to draw on the window
    let mut canvas = window.into_canvas();
    canvas.set_scale(3.0, 3.0).unwrap();

    let creator = canvas.texture_creator();
    let mut texture = creator
        .create_texture_target(PixelFormat::RGB24, 256, 240)
        .unwrap();

    // To fix the texture being blurry
    texture.set_scale_mode(render::ScaleMode::Nearest);

    // Load the game into a byte vector, then create a Rom
    let bytes: Vec<u8> = std::fs::read(input_file_path).unwrap();
    let rom = Rom::new(&bytes).unwrap();

    let bank_frame = show_tile_bank(&rom.chr_rom, bank);

    texture.update(None, &bank_frame.data, 256 * 3).unwrap();
    canvas.copy(&texture, None, None).unwrap();
    canvas.present();

    loop {
        for event in event_pump.poll_iter() {
            match event {
                Event::Quit { .. }
                | Event::KeyDown {
                    keycode: Some(Keycode::Escape),
                    ..
                } => std::process::exit(0),
                _ => { /* do nothing */ }
            }
        }
    }
}
