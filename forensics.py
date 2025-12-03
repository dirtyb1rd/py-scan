import re
import string
from PIL import Image, ExifTags


def extract_exif(path: str):
    # grab metadata from pics
    img = Image.open(path)
    info = img.getexif()
    if info:
        for tag, value in info.items():
            tag_name = ExifTags.TAGS.get(tag, tag)
            print(f"{tag_name}: {value}")
    else:
        print("no exif found")


def scan_pii(path: str):
    # look for emails and ips in files
    email_regex = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
    ip_regex = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"

    with open(path, "r", errors="ignore") as f:
        content = f.read()

        emails = re.findall(email_regex, content)
        ips = re.findall(ip_regex, content)

        print(f"found {len(emails)} emails:")
        for e in emails:
            print(f"  {e}")

        print(f"found {len(ips)} ips:")
        for i in ips:
            print(f"  {i}")


def get_strings(path: str, min_len: int = 4) -> None:
    """extract printable ascii strings from binary files"""
    printable = set(string.printable) - set(string.whitespace) | {" "}

    with open(path, "rb") as f:
        result = []
        current = []

        for byte in f.read():
            char = chr(byte)
            if char in printable:
                current.append(char)
            else:
                if len(current) >= min_len:
                    result.append("".join(current))
                current = []

        # catch any remaining string at end of file
        if len(current) >= min_len:
            result.append("".join(current))

    print(f"found {len(result)} strings (min length {min_len}):")
    for s in result:
        print(f"  {s}")
