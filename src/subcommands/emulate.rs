use std::collections::HashMap;

use sdl3::{event::Event, keyboard::Keycode, pixels::PixelFormat};

use crate::{
    bus::Bus,
    cpu::CPU,
    joypad,
    render::{self, frame::Frame},
    rom::Rom,
};

pub fn run(rom_path: &str) {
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
    texture.set_scale_mode(sdl3::render::ScaleMode::Nearest);

    let bytes: Vec<u8> = std::fs::read(rom_path).unwrap();
    let rom = Rom::new(&bytes).unwrap();

    let mut frame = Frame::new();

    // TODO refactor to a module (maybe in this same file)
    let mut key_map = HashMap::new();
    key_map.insert(Keycode::Down, joypad::JoypadButton::DOWN);
    key_map.insert(Keycode::Up, joypad::JoypadButton::UP);
    key_map.insert(Keycode::Right, joypad::JoypadButton::RIGHT);
    key_map.insert(Keycode::Left, joypad::JoypadButton::LEFT);
    key_map.insert(Keycode::Space, joypad::JoypadButton::SELECT);
    key_map.insert(Keycode::Return, joypad::JoypadButton::START);
    key_map.insert(Keycode::A, joypad::JoypadButton::BUTTON_A);
    key_map.insert(Keycode::S, joypad::JoypadButton::BUTTON_B);

    // the game cycle
    let bus = Bus::new(rom, move |ppu, joypad| {
        render::render(ppu, &mut frame);
        texture.update(None, &frame.data, 256 * 3).unwrap();

        canvas.copy(&texture, None, None).unwrap();

        canvas.present();

        // Handle user input
        for event in event_pump.poll_iter() {
            match event {
                // Quit event
                Event::Quit { .. }
                | Event::KeyDown {
                    keycode: Some(Keycode::Escape),
                    ..
                } => std::process::exit(0),

                Event::KeyDown {
                    keycode: Some(keycode),
                    ..
                } => {
                    if let Some(button) = key_map.get(&keycode) {
                        println!("{:?} pressed", button);
                        joypad.set_button_pressed_status(*button, true);
                    }
                }

                Event::KeyUp {
                    keycode: Some(keycode),
                    ..
                } => {
                    if let Some(button) = key_map.get(&keycode) {
                        joypad.set_button_pressed_status(*button, false);
                    }
                }

                _ => { /* do nothing */ }
            }
        }

        // TODO calibrate this value
        // will need to fix the speed like the post on nesdev
        std::thread::sleep(std::time::Duration::new(0, 5000_000));
    });

    let mut cpu = CPU::new(bus);

    cpu.reset();
    cpu.run();
}
