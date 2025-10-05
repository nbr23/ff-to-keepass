# Firefox CSV to KeePass XML Converter

Convert Firefox password exports into KeePass XML format for importing into MacPass.

## Usage

```bash
python convert.py --input <firefox_export.csv> --output <output.xml> [--name <name>]
```

### Parameters

- `--input`, `-i`: Firefox CSV password export file
- `--output`, `-o`: Output KeePass XML file
- `--name`, `-n`: Optional name suffix (e.g., "Work" creates "Firefox Work")

### Example

```bash
python convert.py -i passwords.csv -o passwords.xml -n Personal
```

## Importing into MacPass

1. Export passwords from Firefox (Settings → Privacy & Security → Passwords → Export)

2. Convert the CSV file:
   ```bash
   python convert.py -i firefox_passwords.csv -o output.xml
   ```

3. Import into MacPass:
   - Open MacPass
   - Create a new database
   - File → Import → KeePass XML
   - Select your `output.xml` file

4. Set database password:
   - File → Change Master Password
   - Set your password
   - Save the database
