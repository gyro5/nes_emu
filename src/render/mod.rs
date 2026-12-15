use crate::{
    ppu::NesPPU,
    render::{frame::Frame, rect::Rect},
    rom::Mirroring,
};

pub mod frame;
pub mod palette;
pub mod rect;

/// Render a full game screen to a Frame (background + sprite).
pub fn render(ppu: &NesPPU, frame: &mut Frame) {
    render_background(ppu, frame);
    render_sprite(ppu, frame);
}

// TODO add comment explaining
fn render_background(ppu: &NesPPU, frame: &mut Frame) {
    let (main_nametable, second_nametable) = match (&ppu.mirroring, ppu.ctrl_reg.nametable_addr()) {
        (Mirroring::Vertical, 0x2000)
        | (Mirroring::Vertical, 0x2800)
        | (Mirroring::Horizontal, 0x2000)
        | (Mirroring::Horizontal, 0x2400) => (&ppu.vram[0..1024], &ppu.vram[1024..2048]),

        (Mirroring::Vertical, 0x2400)
        | (Mirroring::Vertical, 0x2C00)
        | (Mirroring::Horizontal, 0x2800)
        | (Mirroring::Horizontal, 0x2C00) => (&ppu.vram[1024..2048], &ppu.vram[0..1024]),

        (_, _) => {
            panic!("Not supported mirroring type {:?}", ppu.mirroring);
        }
    };

    let scroll_x = ppu.scrl_reg.scroll_x as usize;
    let scroll_y = ppu.scrl_reg.scroll_y as usize;

    if scroll_x > 0 {
        render_background_split_x(ppu, frame, main_nametable, second_nametable);
    } else if scroll_y > 0 {
        render_background_scroll_y(ppu, frame, main_nametable, second_nametable);
    } else {
        // Static background (no scroll)
        render_name_table(ppu, frame, main_nametable, Rect::new(0, 0, 256, 240), 0, 0);
    }
}

fn render_background_split_x(
    ppu: &NesPPU,
    frame: &mut Frame,
    main_nametable: &[u8],
    second_nametable: &[u8],
) {
    // See after step 4 in https://www.nesdev.org/wiki/PPU_scrolling#The_common_case
    let top_scroll_x = ppu.prev_scroll_x_save as usize + (ppu.ctrl_reg.bits() & 0b1) as usize * 256;
    let bottom_scroll_x = ppu.scrl_reg.scroll_x as usize;
    let split = ppu.split_scanline as usize;

    // Top split
    render_name_table(
        ppu,
        frame,
        main_nametable,
        Rect::new(top_scroll_x, 0, 256, split),
        -(top_scroll_x as isize),
        0,
    );
    if top_scroll_x > 0 {
        render_name_table(
            ppu,
            frame,
            second_nametable,
            Rect::new(0, 0, top_scroll_x, split),
            (256 - top_scroll_x) as isize,
            0,
        );
    }

    // Bottom split
    render_name_table(
        ppu,
        frame,
        main_nametable,
        Rect::new(bottom_scroll_x, split, 256, 240),
        -(bottom_scroll_x as isize),
        0,
    );
    if bottom_scroll_x > 0 {
        render_name_table(
            ppu,
            frame,
            second_nametable,
            Rect::new(0, split, bottom_scroll_x, 240),
            (256 - bottom_scroll_x) as isize,
            0,
        );
    }
}

fn render_background_scroll_y(
    ppu: &NesPPU,
    frame: &mut Frame,
    main_nametable: &[u8],
    second_nametable: &[u8],
) {
    let scroll_x = ppu.scrl_reg.scroll_x as usize;
    let scroll_y = ppu.scrl_reg.scroll_y as usize;

    render_name_table(
        ppu,
        frame,
        main_nametable,
        Rect::new(scroll_x, scroll_y, 256, 240),
        -(scroll_x as isize),
        -(scroll_y as isize),
    );

    render_name_table(
        ppu,
        frame,
        second_nametable,
        Rect::new(0, 0, 256, scroll_y),
        0,
        (240 - scroll_y) as isize,
    );
}

/// Render a nametable/frame as the background to a Frame struct.
///
/// **HOW RENDERING BACKGROUND WORKS:**
///
/// 3 memory sections responsible for background rendering:
/// - Pattern table - Aka 1 of the 2 banks from CHR ROM
/// - Nametable - The frame data stored in the 2 KiB VRAM, prepared by the CPU
/// - Palette table - To provide the actual colors, stored in internal PPU memory
///
/// The background is 32x30 tiles, each tile is 8x8 and made from a tile in 1 of the
/// tile banks. Thus, each frame is 32x30=960 tiles, with 1 byte for each tile.
///
/// 64 bytes are used to specify the palette, so 1 frame is 960 + 64 = 1024 bytes.
/// VRAM has 2 KiB, so it can hold 2 frames/nametables. Which frame to be displayed
/// is determined by bit 0 and bit 1 of the PPU control register.
///
/// To draw the current background:
/// 1. Determine which frame/nametable should be used.
/// 2. Determine which CHR ROM bank should be used for background tiles (by reading
/// bit 4 from the PPU control register ~ `get_bg_bank_base_addr()` function).
/// 3. Read 960 bytes from the specified nametable/frame and draw on the screen.
fn render_name_table(
    ppu: &NesPPU,
    frame: &mut Frame,
    name_table: &[u8],
    view_port: Rect,
    shift_x: isize,
    shift_y: isize,
) {
    let bank_base = ppu.ctrl_reg.get_bg_bank_base_addr();

    // For all tiles in this nametable
    for i in 0..960 {
        // Calculate tile coordinates on the 32x30-tile screen
        let tile_x = i % 32;
        let tile_y = i / 32;

        // Tile index from the nametable/frame in VRAM
        let tile_n = name_table[i] as u16;

        // Get the palette and color set
        let palette = ppu.background_palette(tile_x, tile_y, &name_table[960..1024]);

        render_one_tile_with_shift(
            &ppu.chr_rom,
            frame,
            tile_x * 8,
            tile_y * 8,
            tile_n,
            bank_base,
            &palette,
            shift_x,
            shift_y,
            &view_port,
        );
    }
}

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
the first bit of byte 8 (higher byte = high bit).
*/

/// Render one tile on the screen given the coordinates the tile should be on the screen
/// - `tile_x`, `tile_y`: The coordinate of the top-left pixel of the tile
/// on the screen.
/// - `tile_n`: The index of the tile pattern from CHR ROM bank
/// - `bank`: The base address of the CHR ROM bank to calculate the tile pattern
/// address in the CHR ROM
/// - `color_indices`: An array of 4 indices for 4 colors in the system palette, to be
/// used for rendering the current tile
/// - `shift_x`: Shift in the x axis of the whole nametable
/// - `shift_y`: Shift in the y axis of the whole nametable
/// - `view_port`: The visible rectangle region of the nametable
///
/// The shift parameters are for scrolling, as a tile might be partially present
/// on the screen.
pub fn render_one_tile_with_shift(
    chr_rom: &Vec<u8>,
    frame: &mut Frame,
    tile_x: usize,
    tile_y: usize,
    tile_n: u16,
    bank: u16,
    color_indices: &[u8; 4],
    shift_x: isize,
    shift_y: isize,
    view_port: &Rect,
) {
    // Get the tile pattern for the current tile
    let tile_base = (bank + tile_n * 16) as usize;
    let tile = &chr_rom[tile_base..=tile_base + 15]; // the 16 bytes for tile pattern

    // For each row of pixel in the tile
    for y in 0..=7 {
        // The 2 bytes that represent this row (see the explanation above this function)
        let upper = tile[y + 8];
        let lower = tile[y];

        // For each pixel in the current row
        for x in 0..=7 {
            // In a byte: bit 7, bit 6, ..., bit 0
            // To pixel: pixel 0, pixel 1, ..., pixel 7
            let bit_idx = 7 - x;
            let value = (1 & (upper >> bit_idx)) << 1 | (1 & (lower >> bit_idx));

            // Coordinates of this pixel
            let pixel_x = tile_x + x;
            let pixel_y = tile_y + y;

            // If pixel is in the viewport -> Render it
            if view_port.x1 <= pixel_x
                && pixel_x < view_port.x2
                && view_port.y1 <= pixel_y
                && pixel_y < view_port.y2
            {
                // Calculate pixel coordinates from tile coordinates
                // Due to the way it is constructed, value can only be 0 -> 3.
                frame.set_pixel(
                    (shift_x + pixel_x as isize) as usize,
                    (shift_y + pixel_y as isize) as usize,
                    palette::SYSTEM_PALLETE[color_indices[value as usize] as usize],
                );
            }
        }
    }
}

const DEFAULT_VIEWPORT: Rect = Rect::new(0, 0, 256, 240);

pub fn render_one_tile(
    chr_rom: &Vec<u8>,
    frame: &mut Frame,
    tile_x: usize,
    tile_y: usize,
    tile_n: u16,
    bank: u16,
    color_indices: &[u8; 4],
) {
    render_one_tile_with_shift(
        chr_rom,
        frame,
        tile_x,
        tile_y,
        tile_n,
        bank,
        color_indices,
        0,
        0,
        &DEFAULT_VIEWPORT,
    );
}

/// Render all sprites into the Frame.
///
/// *HOW SPRITE RENDERING WORKS:*
///
/// The PPU has 256 bytes of OAM data to store current sprite state. Each sprite
/// tile uses 4 bytes, so there can be maximum 64 sprite tiles on the screen.
///
/// The 4 bytes: [3][2][1][0]
/// - Byte 0: Y position of the top of the sprite
///
/// - Byte 1: The index of the tile pattern in the CHR ROM bank, the bank is
/// specified by bit 3 of the PPU control register (for 8x8 sprites).
///
/// - Byte 2: Attributes, aka how to draw the sprite. Bits 0-1 specifies the
/// palette, bit 5 (0=in front of background, 1=behind background), bit 6, 7
/// flips sprite horizontally or vertically (respectively).
///
/// - Byte 3: X position of the left side of the sprite.
fn render_sprite(ppu: &NesPPU, frame: &mut Frame) {
    for i in (0..ppu.oam_data.len()).step_by(4).rev() {
        // Byte 0 and 3 => Y and X coordinates
        let tile_x = ppu.oam_data[i + 3] as usize;
        let tile_y = ppu.oam_data[i] as usize;

        // Byte 1: index of the tile pattern in the CHR ROM bank
        let tile_idx = ppu.oam_data[i + 1] as u16;

        // Byte 2: attributes
        let byte2 = ppu.oam_data[i + 2];
        let flip_vertical = byte2 >> 7 & 1 == 1;
        let flip_horizontal = byte2 >> 6 & 1 == 1;
        let palette_idx = byte2 & 0b11;
        let sprite_palette = ppu.sprite_palette(palette_idx);
        let bank_base = ppu.ctrl_reg.get_sprite_bank_base_addr();

        let tile_base = (bank_base + tile_idx * 16) as usize; // 16 byte per tile
        let tile = &ppu.chr_rom[tile_base..=tile_base + 15];

        // For each row of pixel
        for y in 0..=7 {
            let upper = tile[y + 8];
            let lower = tile[y];

            // For each pixel
            for x in 0..=7 {
                // In a byte: bit 7, bit 6, ..., bit 0
                // To pixel: pixel 0, pixel 1, ..., pixel 7
                let bit_idx = 7 - x;
                let value = (1 & (upper >> bit_idx)) << 1 | (1 & (lower >> bit_idx));

                // 0b00 -> Skip because the pixel should be transparent
                if value == 0b00 {
                    continue;
                }

                // Place the pixel based on how it is flipped
                let (pixel_x, pixel_y) = match (flip_horizontal, flip_vertical) {
                    (false, false) => (tile_x + x, tile_y + y),
                    (true, false) => (tile_x + 7 - x, tile_y + y),
                    (false, true) => (tile_x + x, tile_y + 7 - y),
                    (true, true) => (tile_x + 7 - x, tile_y + 7 - y),
                };

                frame.set_pixel(
                    pixel_x,
                    pixel_y,
                    palette::SYSTEM_PALLETE[sprite_palette[value as usize] as usize],
                );
            }
        }
    }
}
