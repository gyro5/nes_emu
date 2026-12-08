/// Represent 1 game frame (256x240)
pub struct Frame {
    // Represented as 1D array for SDL to use
    pub data: Vec<u8>,
}

impl Frame {
    const WIDTH: usize = 256;
    const HEIGHT: usize = 240;

    pub fn new() -> Self {
        Frame {
            // 3 bytes for RGB per pixel
            data: vec![0; Frame::WIDTH * Frame::HEIGHT * 3],
        }
    }

    pub fn set_pixel(&mut self, x: usize, y: usize, rgb: (u8, u8, u8)) {
        // Calculate the index of the starting byte of the pixel at (x,y)
        let index = y * 3 * Frame::WIDTH + x * 3;

        // If the 3 bytes for the pixel will be in range
        if index + 2 < self.data.len() {
            self.data[index] = rgb.0;
            self.data[index + 1] = rgb.1;
            self.data[index + 2] = rgb.2;
        }
    }
}