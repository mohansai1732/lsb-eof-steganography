from PIL import Image
import numpy as np
import sys

def encode_message(image_path, message, output_path):
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)

    message += "###END###"
    binary_message = ''.join(format(ord(c), '08b') for c in message)
    msg_len = len(binary_message)

    flat = arr.reshape(-1)  # flatten to 1D: R,G,B,R,G,B,...
    if msg_len > flat.size:
        print("Message too long for this image.")
        sys.exit(1)

    # Convert message bits to a numpy array
    bits = np.array([int(b) for b in binary_message], dtype=np.uint8)

    # Clear the last bit of the pixels we're about to use, then OR in the message bits
    flat[:msg_len] = (flat[:msg_len] & 0b11111110) | bits

    encoded = flat.reshape(arr.shape)
    Image.fromarray(encoded, "RGB").save(output_path, "PNG")
    print(f"Message hidden successfully in {output_path}")

if __name__ == "__main__":
    encode_message("input.png", "vqdsucwedwghkjghcg           ejdvjewcdjcvedjcedjcq", "output.png")