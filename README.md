# ASRock UEFI profile decoder

This tool reads an ASRock UEFI setup profile and shows each saved setting by name and value.

Many ASRock boards save these profiles with **OC Tweaker > Save User UEFI Setup Profile to Disk**. The file holds raw bytes without setting names. The tool gets the setting names and options from the BIOS image for your board.

Use it to:

- See what a saved profile contains before you load it.
- Find the settings that you changed from the BIOS defaults.
- Keep a readable record of your BIOS settings.

## Does it work with my board?

You can probably use this tool if all of these are true for your motherboard:

1. The board is made by ASRock.
2. The UEFI setup has **Save User UEFI Setup Profile to Disk**. It is at the bottom of the **OC Tweaker** page. A few boards do not have it.
3. You can download the BIOS file for your board from the ASRock support page.

The tool was tested on only one board: the ASRock B450M Steel Legend with BIOS 10.20. ASRock manuals list the menu item on many AM4, AM5, TRX40 and Intel 300, 700 and 800 series boards.

## Requirements

- Python 3.12 or later
- [uv](https://docs.astral.sh/uv/) (optional, for easier installation and running)
- A BIOS image for your board, with the same version that saved the profile. Find your board on the [ASRock support page](https://www.asrock.com/support/index.asp), download the BIOS, and unzip it.
- A profile file that you saved from the UEFI setup to a USB drive

## Install

```sh
git clone https://github.com/AtilioA/asrock-uefi-profile-decoder.git
cd asrock-uefi-profile-decoder
uv sync
```

## Use

Show all settings:

```sh
uv run asrock-profile <BIOS_FILE> <PROFILE_FILE>
```

Show only the settings that differ from the BIOS defaults:

```sh
uv run asrock-profile <BIOS_FILE> <PROFILE_FILE> --changed
```

Other options:

- `--find TEXT` shows only settings whose menu or name contains the text, for example `--find dram`.
- `--csv FILE` saves the settings to a CSV file that you can open in a spreadsheet.

Example output:

```text
OC Tweaker > DRAM Frequency: DDR4-2800  (default: Auto)
CSM(Compatibility Support Module) > CSM: Disabled  (default: Enabled)
```

## Known limits

- The profile does not seem to store some settings. Examples are Secure Boot, boot order, Above 4G Decoding and Re-Size BAR.
- The output includes hidden debug options that the UEFI menu does not show.
- Some numbers show the raw stored value. For example, a DRAM voltage of 1.300 V shows as `1300`.
- The tool reads the profile. It cannot edit or write a profile.

## License

MIT. This project is not affiliated with ASRock.
