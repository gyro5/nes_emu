use crate::{bus::Bus, cpu::CPU, rom::Rom};

pub mod bus;
pub mod cpu;
pub mod mem;
pub mod opcode;
pub mod rom;
pub mod snake;
pub mod trace;
pub mod ppu;

fn main() {
    // snake::run();
    run_file("nes/nestest.nes", "nes/out.txt");
}

fn run_file(input_file_path: &str, _output_file_path: &str) {
    // Load the game into a byte vector, then create a Rom
    let bytes: Vec<u8> = std::fs::read(input_file_path).unwrap();
    let rom = Rom::new(&bytes).unwrap();

    let mut cpu = CPU::new(Bus::new(rom));
    cpu.reset();
    cpu.pc = 0xC000;

    cpu.run_with_callback(|cpu| {
        println!("{}", trace::trace(cpu));
    });
}
