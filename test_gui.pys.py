from PIL import Image, ImageDraw, ImageFont

def generate_techy_icons():
    # Create 128x128 techy icon
    large_img = Image.new('RGBA', (128, 128), (20, 20, 20, 255))  # Dark gray bg
    draw = ImageDraw.Draw(large_img)

    # Draw a stylized shield shape
    points = [(64, 10), (110, 40), (110, 90), (64, 118), (18, 90), (18, 40)]
    draw.polygon(points, fill=(55, 155, 255))
    draw.polygon(points, outline=(30, 100, 200), width=4)

    # Draw keyhole circle in center
    draw.ellipse([54, 54, 74, 74], fill=(20, 20, 20))

    # "PM" text in bright tech blue over shield
    try:
        font = ImageFont.truetype("arialbd.ttf", 36)
    except IOError:
        font = ImageFont.load_default()
    text = "PM"
    bbox = draw.textbbox((0, 0), text, font=font)
    text_w = bbox[2] - bbox[0]
    text_h = bbox[3] - bbox[1]
    text_x = (128 - text_w) // 2
    text_y = (128 - text_h) // 2 + 5
    draw.text((text_x, text_y), text, font=font, fill=(180, 220, 255))

    # Save large icon
    large_img.save("icon.png")
    print("Saved icon.png (128x128)")

    # Create 64x64 taskbar icon by resizing
    small_img = large_img.resize((64, 64), Image.LANCZOS)
    small_img.save("icon_taskbar.png")
    print("Saved icon_taskbar.png (64x64)")

if __name__ == "__main__":
    generate_techy_icons()