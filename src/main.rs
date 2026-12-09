use clap::{Arg, Command, builder::PossibleValuesParser};
use sdl3::{event::Event, keyboard::Keycode, pixels::PixelFormat};

use crate::{
    bus::Bus,
    cpu::CPU,
    ppu::NesPPU,
    render::frame::Frame,
    rom::Rom,
    subcommands::{snake, tile_viewer, trace},
};

pub mod bus;
pub mod cpu;
pub mod mem;
pub mod opcode;
pub mod ppu;
pub mod render;
pub mod rom;
pub mod subcommands;

fn main() {
    let app_m = Command::new("nes_emu")
        .arg_required_else_help(true)
        .version("0.1.0")
        .about("Toy NES emulator")
        .subcommand(Command::new("snake").about("Run test snake game"))
        .subcommand(
            Command::new("tile")
                .about("Run the tile viewer tool for the given ROM")
                .arg(
                    Arg::new("bank")
                        .short('b')
                        .long("bank")
                        .default_value("left")
                        .value_parser(PossibleValuesParser::new(["left", "right"]))
                        .ignore_case(true),
                ),
        )
        .subcommand(Command::new("play").about("Play a NES game"))
        .subcommand(
            Command::new("trace").about("Print a trace of the CPU").arg(
                Arg::new("start")
                    .short('s')
                    .long("start")
                    .help("Starting program counter address (for special test ROM)"),
            ),
        )
        .arg(Arg::new("rom").help("The ROM file"))
        .get_matches();

    match app_m.subcommand_name() {
        Some("snake") => snake::run(),
        Some("tile") => {
            let sub_m = app_m.subcommand_matches("tile").unwrap();
            let rom_path = app_m.get_one::<String>("rom").expect("No ROM provided.");
            let bank = match sub_m.get_one::<String>("bank").unwrap().as_str() {
                "left" => tile_viewer::Bank::Left,
                "right" => tile_viewer::Bank::Right,
                _ => panic!("Should not happen: clap should catch this"),
            };

            // Run the tile viewer
            tile_viewer::run(rom_path, bank);
        }
        Some("play") => {
            // let _sub_m = app_m.subcommand_matches("play").unwrap();
            let rom_path = app_m.get_one::<String>("rom").expect("No ROM provided.");

            // TODO refactor to a new module (emulate)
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

            // the game cycle
            let bus = Bus::new(rom, move |ppu: &NesPPU| {
                render::render(ppu, &mut frame);
                texture.update(None, &frame.data, 256 * 3).unwrap();

                canvas.copy(&texture, None, None).unwrap();

                canvas.present();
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

                // TODO calibrate this value
                // will need to fix the speed like the post on nesdev
                std::thread::sleep(std::time::Duration::new(0, 7000_000));
            });

            let mut cpu = CPU::new(bus);

            cpu.reset();
            cpu.run();
        }
        Some("trace") => {
            let rom_path = app_m.get_one::<String>("rom").expect("No ROM provided.");
            let sub_m = app_m.subcommand_matches("trace").unwrap();
            let start = sub_m.get_one::<String>("start").map(|s| {
                u16::from_str_radix(s, 16).expect("Starting address needs to be a 16-bit integer")
            });
            trace::run(rom_path, start);
        }
        _ => unreachable!("clap should ensure only valid subcommand is used"),
    }

    // let mut cpu = CPU::new(Bus::new(rom));
    // cpu.reset();
    // cpu.pc = 0xC000;

    // cpu.run_with_callback(|cpu| {
    //     println!("{}", trace::trace(cpu));
    // });
}
