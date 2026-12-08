use sdl3::{event::Event, keyboard::Keycode, pixels::PixelFormat, render};

use crate::rom::Rom;
use crate::{frame::Frame, pallette};

fn show_tile_bank(chr_rom: &Vec<u8>, bank: usize) -> Frame {
    assert!(bank <= 1);

    let mut frame = Frame::new();
    let mut tile_y = 0;
    let mut tile_x = 0;
    let bank = (bank * 0x1000) as usize;

    for tile_n in 0..255 {
        if tile_n != 0 && tile_n % 20 == 0 {
            tile_y += 10;
            tile_x = 0;
        }
        let tile = &chr_rom[(bank + tile_n * 16)..=(bank + tile_n * 16 + 15)];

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
                frame.set_pixel(tile_x + x, tile_y + y, rgb)
            }
        }

        tile_x += 10;
    }
    frame
}

pub fn run(input_file_path: &str) {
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

    let right_bank = show_tile_bank(&rom.chr_rom, 0);

    texture.update(None, &right_bank.data, 256 * 3).unwrap();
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
