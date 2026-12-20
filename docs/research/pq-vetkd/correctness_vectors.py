"""Independent fixed vector for polynomial multiplication and the scalar wire codec."""
import argparse
import csv
import io
from pathlib import Path

PATH = Path(__file__).with_name("coefficients.csv")
N = 256
Q = 2**30 - 2**18 + 1


def vector():
    a = [(i**4 + 177_013 * i + 3) % Q for i in range(N)]
    b = [(-1)**i * (i * i + 5) % Q for i in range(N)]
    a[:6] = [0, 1, Q - 1, 2**21 - 1, 2**21, 2**21 + 1]
    c = [0] * N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            k = i + j
            c[k % N] += x * y if k < N else -x * y
    out = io.StringIO()
    rows = csv.writer(out, lineterminator="\n")
    rows.writerow(["index", "a", "b", "product", "compressed_a", "decompressed_a"])
    for i, x in enumerate(a):
        y = ((x + 2**21) // 2**22) % 256
        rows.writerow([i, x, b[i], c[i] % Q, y, (y * Q + 128) // 256])
    return out.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate the fixture")
    args = parser.parse_args()
    if args.write:
        PATH.write_text(vector(), encoding="ascii")
    elif PATH.read_text(encoding="ascii") != vector():
        raise SystemExit("Coefficient fixture differs from independent calculation")
    else:
        print("Verified all 256 coefficient products and scalar round trips.")
