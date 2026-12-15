use std::{collections::HashMap, time::{Duration, Instant}};

use sdl3::{
    audio::{AudioFormat, AudioSpec},
    event::Event,
    keyboard::Keycode,
    pixels::PixelFormat,
};

use crate::{
    bus::Bus,
    cpu::CPU,
    joypad,
    render::{self, frame::Frame},
    rom::Rom,
};

const NANO_SEC_PER_FRAME: Duration = Duration::from_nanos(1_000_000_000 / 60);

// The -500_000 is to account for the extra overhead, otherwise it will be lower
// then 60 FPS and audio is a bit cracked.
const OVERHEAD_NANO_SEC: Duration = Duration::from_nanos(500_000);

pub fn run(rom_path: &str) {
    // Set up SDL3 (following the example in the docs)
    let sdl_context = sdl3::init().unwrap();

    // Get the video subsystem to use graphic functionality
    let video_subsystem = sdl_context.video().unwrap();

    // Create a window
    let window = video_subsystem
        .window(&format!("Playing: {rom_path}"), 256 * 3, 240 * 3)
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

    // Create a frame for holding graphic buffer TODO second nametable?
    let mut frame = Frame::new();

    // Get an eventpump
    let mut event_pump = sdl_context.event_pump().unwrap();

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

    let audio_subsytem = sdl_context.audio().unwrap();
    let source_freq = 44100;
    let source_spec = AudioSpec {
        freq: Some(source_freq),
        channels: Some(1),
        format: Some(AudioFormat::f32_sys()),
    };
    let audio_device = audio_subsytem.open_playback_device(&source_spec).unwrap();
    let audio_stream = audio_device.open_device_stream(Some(&source_spec)).unwrap();
    audio_stream.resume().unwrap();

    // Read the ROM file into a Rom struct
    let bytes: Vec<u8> = std::fs::read(rom_path).unwrap();
    let rom = Rom::new(&bytes).unwrap();

    // the game cycle
    let bus = Bus::new(rom, move |ppu, joypad, apu| {
        // To sync to 60 FPS
        let frame_start = Instant::now();

        // Put audio samples on the audio stream
        audio_stream.put_data_f32(apu.get_samples_buffer()).unwrap();
        audio_stream.flush().unwrap();
        apu.clear_buffer();

        // Render graphics into the frame, then display the frame
        render::render(ppu, &mut frame);
        texture.update(None, &frame.data, 256 * 3).unwrap(); // TODO fix hardcode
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

        // Delay enough for 60 fps
        std::thread::sleep(NANO_SEC_PER_FRAME - frame_start.elapsed() - OVERHEAD_NANO_SEC);
    });

    let mut cpu = CPU::new(bus);

    cpu.reset();
    cpu.run();
}
