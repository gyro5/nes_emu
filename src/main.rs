use clap::{Arg, Command, builder::PossibleValuesParser};

pub mod bus;
pub mod cpu;
pub mod frame;
pub mod mem;
pub mod opcode;
pub mod pallette;
pub mod ppu;
pub mod render;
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
                )
                .arg(
                    Arg::new("bank")
                        .short('b')
                        .long("bank")
                        .default_value("left")
                        .value_parser(PossibleValuesParser::new(["left", "right"]))
                        .ignore_case(true),
                ),
        )
        .get_matches();

    match app_m.subcommand_name() {
        Some("snake") => snake::run(),
        Some("tile") => {
            let sub_m = app_m.subcommand_matches("tile").unwrap();
            let rom_path = sub_m.get_one::<String>("rom").unwrap();
            let bank = match sub_m.get_one::<String>("bank").unwrap().as_str() {
                "left" => tile_viewer::Bank::Left,
                "right" => tile_viewer::Bank::Right,
                _ => panic!("Should not happen: clap should catch this"),
            };

            tile_viewer::run(rom_path, bank);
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
