use clap::{Arg, Command};

pub mod bus;
pub mod cpu;
pub mod frame;
pub mod mem;
pub mod opcode;
pub mod pallette;
pub mod ppu;
pub mod rom;
pub mod snake;
pub mod tile_viewer;
pub mod trace;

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
                    Arg::new("rom")
                        .help("The ROM file to display tiles")
                        .required(true),
                ),
        )
        .get_matches();

    match app_m.subcommand_name() {
        Some("snake") => snake::run(),
        Some("tile") => {
            let rom_path = app_m
                .subcommand_matches("tile")
                .unwrap()
                .get_one::<String>("rom")
                .unwrap();

            tile_viewer::run(rom_path);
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
