use sdl3::{event::Event, keyboard::Keycode, pixels::PixelFormat, render};

use crate::rom::Rom;
use crate::{render::frame::Frame, render::palette};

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
    let bank_base = bank_idx * 0x1000;

    let colors = [
        palette::SYSTEM_PALLETE[0x01],
        palette::SYSTEM_PALLETE[0x23],
        palette::SYSTEM_PALLETE[0x27],
        palette::SYSTEM_PALLETE[0x30],
    ];

    for tile_n in 0..255 {
        // 20 tiles per row
        if tile_n != 0 && tile_n % 20 == 0 {
            tile_y += 10;
            tile_x = 0;
        }

        crate::render::render_one_tile(
            chr_rom, &mut frame, tile_x, tile_y, tile_n, bank_base, &colors,
        );

        tile_x += 10;
    }
    frame
}

// TODO add arrow key to switch bank instead of command line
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
