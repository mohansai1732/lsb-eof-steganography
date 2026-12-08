from PIL import Image
import numpy as np

def decode_message(image_path):
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.reshape(-1)

    delimiter = "###END###"
    delimiter_bits_needed = len(delimiter) * 8

    # Only look as far as we reasonably need to (cap it, e.g. first 200,000 bits ~ 25,000 chars)
    search_limit = min(flat.size, 200_000)
    bits = (flat[:search_limit] & 1).astype(np.uint8)

    # Group into bytes and convert to characters in bulk
    num_chars = len(bits) // 8
    bits = bits[:num_chars * 8].reshape(-1, 8)
    byte_values = bits.dot(1 << np.arange(7, -1, -1))  # vectorized binary-to-int
    chars = ''.join(chr(b) for b in byte_values)

    if delimiter in chars:
        return chars.split(delimiter)[0]
    return "No hidden message found within search limit."

if __name__ == "__main__":
    result = decode_message("output.png")
    print("Hidden message:", result)