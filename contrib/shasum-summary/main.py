import glob
import string
import argparse
import subprocess
from collections import defaultdict

USERNAME_ALPHABET = list(string.ascii_letters)
SYMBOLS = ["◆", "▞", "▄", "▀", "▌", "▐", "▚"]
SYMBOL_MATCH = "█"
SYMBOL_MISSING = "X"


def nested_dict():
    """Dict that creates missing intermediate levels on access."""
    return defaultdict(nested_dict)


def user_symbol(idx):
    return USERNAME_ALPHABET[idx % len(USERNAME_ALPHABET)]


def short_artifact(artifact, release):
    return artifact.replace(f"bitcoin-{release}-", "")


def git_diff(*args):
    p = subprocess.run(
        ["git", "diff", "--no-commit-id", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return p.stdout.strip().split("\n")


def changed_files(diffrange):
    changed_files = set()
    for line in git_diff("--name-only", diffrange):
        # filter out changed files where the path does not start with a number
        # (as part of the release version) and signatures files (*.asc)
        if (
            not len(line) == 0
            and line[0] in string.digits
            and not line.endswith(".asc")
        ):
            path_parts = line.split("/")
            if len(path_parts) == 3:
                # <release>/<user>/<SHASUM file>
                release, _, filename = path_parts
                changed_files.add((release, filename))
    return changed_files


def read_files(changed_files):
    data = nested_dict()
    for release, filename in changed_files:
        for file in glob.glob(f"{release}/*/{filename}"):
            user = file.split("/")[1]
            hashsums = data[release][filename][user]
            with open(file) as f:
                for line in f.readlines():
                    if len(line.strip()) == 0:
                        continue

                    hashsum, artifact = line.strip().split("  ")
                    hashsums[artifact] = hashsum

                    # Lint
                    assert release in artifact, f"{filename}: {artifact} does not contain release version {release}"
                    if "codesignatures" in artifact:
                        assert f"codesignatures-{release}" in artifact, f"{filename}: {artifact} signatures attached from incorrect tag"
    return data


def hash_to_symbol(hash, hashes):
    # all hashes match
    if len(hashes) == 1:
        return SYMBOL_MATCH
    # Sorting the hashes by occurrence count descending allows us to
    # display the most common hash (if any) with the same symbol.
    # If no hashes match, we essentially pick a random symbol.
    sorted_hashes = dict(sorted(hashes.items(), reverse=True, key=lambda item: item[1]))
    return SYMBOLS[list(sorted_hashes.keys()).index(hash) % len(SYMBOLS)]


def print_summaries(data):
    for release in sorted(data):
        for filename in sorted(data[release]):
            users = data[release][filename]
            artifacts = defaultdict(lambda: defaultdict(int))
            for hashsums in users.values():
                for artifact, hashsum in hashsums.items():
                    artifacts[artifact][hashsum] += 1

            artifact_max_length = max(
                len(short_artifact(artifact, release)) for artifact in artifacts
            )

            user_symbols = [user_symbol(idx) for idx in range(len(users))]
            text = f"`{filename}` summary for release `{release}`\n"
            text += "```\n"
            text += f"{'User (see mapping below)'.ljust(artifact_max_length, ' ')} {' '.join(user_symbols)}\n"
            for artifact in sorted(artifacts):
                symbols = " ".join(
                    [
                        hash_to_symbol(hashsums[artifact], artifacts[artifact])
                        if artifact in hashsums
                        else SYMBOL_MISSING
                        for hashsums in users.values()
                    ]
                )
                text += f"{short_artifact(artifact, release).ljust(artifact_max_length, ' ')} {symbols}\n"
            text += "```\n\n"

            text += "<details><summary>Details</summary>\n"
            text += f"Symbols:\n\n"
            text += f"- all hashes match: `{SYMBOL_MATCH}`\n"
            text += f"- missing hash: `{SYMBOL_MISSING}`\n"
            text += f"- hash mismatch: one of `{'`, `'.join(SYMBOLS)}`\n\n"
            text += "Username mapping:\n"
            for symbol, user in zip(user_symbols, users):
                text += f"- {symbol}: {user}\n"
            text += "\n</details>\n"
            print(text)


def main():
    parser = argparse.ArgumentParser(description="Output a SHASUM summary to stdout")
    parser.add_argument(
        "diffrange",
        type=str,
        help="Only look at added or changed files in the diff-range",
    )
    args = parser.parse_args()

    changed_shasum_files = changed_files(args.diffrange)
    data = read_files(changed_shasum_files)
    print_summaries(data)


if __name__ == "__main__":
    main()
