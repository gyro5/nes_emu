use clap::{Arg, Command, builder::PossibleValuesParser};

use crate::subcommands::{emulate, snake, tile_viewer, trace};

pub mod apu;
pub mod bus;
pub mod constants;
pub mod cpu;
pub mod joypad;
pub mod mem;
pub mod opcode;
pub mod ppu;
pub mod render;
pub mod rom;
pub mod subcommands;

fn main() {
    // Define the arguments and subcommands
    // TODO refactor subcommand to the owning module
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

    // Subcommand matching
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
            emulate::run(rom_path);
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
}
