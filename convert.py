#!/usr/bin/env python3

import csv
import sys
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from xml.dom import minidom
from datetime import datetime, timezone
import uuid
import base64
import argparse


def extract_domain(url):
    if not url:
        return "Unknown"
    try:
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if domain.startswith('www.'):
            domain = domain[4:]
        return domain if domain else url
    except:
        return url


def generate_uuid():
    return base64.b64encode(uuid.uuid4().bytes).decode('utf-8')


def get_timestamp():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def create_keepass_xml(csv_file, xml_file, name=None):
    root = ET.Element('KeePassFile')

    meta = ET.SubElement(root, 'Meta')
    generator = ET.SubElement(meta, 'Generator')
    generator.text = 'Firefox CSV Converter'

    db_name = ET.SubElement(meta, 'DatabaseName')
    if name:
        db_name.text = f'Firefox {name}'
    else:
        db_name.text = 'Firefox Passwords'

    timestamp = get_timestamp()

    db_name_changed = ET.SubElement(meta, 'DatabaseNameChanged')
    db_name_changed.text = timestamp

    db_desc = ET.SubElement(meta, 'DatabaseDescription')
    db_desc.text = ''

    db_desc_changed = ET.SubElement(meta, 'DatabaseDescriptionChanged')
    db_desc_changed.text = timestamp

    default_username = ET.SubElement(meta, 'DefaultUserName')
    default_username.text = ''

    default_username_changed = ET.SubElement(meta, 'DefaultUserNameChanged')
    default_username_changed.text = timestamp

    maintenance = ET.SubElement(meta, 'MaintenanceHistoryDays')
    maintenance.text = '365'

    color = ET.SubElement(meta, 'Color')
    color.text = ''

    master_changed = ET.SubElement(meta, 'MasterKeyChanged')
    master_changed.text = timestamp

    master_rec = ET.SubElement(meta, 'MasterKeyChangeRec')
    master_rec.text = '-1'

    master_force = ET.SubElement(meta, 'MasterKeyChangeForce')
    master_force.text = '-1'

    mem_protection = ET.SubElement(meta, 'MemoryProtection')
    ET.SubElement(mem_protection, 'ProtectTitle').text = 'False'
    ET.SubElement(mem_protection, 'ProtectUserName').text = 'False'
    ET.SubElement(mem_protection, 'ProtectPassword').text = 'True'
    ET.SubElement(mem_protection, 'ProtectURL').text = 'False'
    ET.SubElement(mem_protection, 'ProtectNotes').text = 'False'

    recycle_enabled = ET.SubElement(meta, 'RecycleBinEnabled')
    recycle_enabled.text = 'True'

    recycle_uuid = ET.SubElement(meta, 'RecycleBinUUID')
    recycle_uuid.text = 'AAAAAAAAAAAAAAAAAAAAAA=='

    recycle_changed = ET.SubElement(meta, 'RecycleBinChanged')
    recycle_changed.text = timestamp

    entry_templates = ET.SubElement(meta, 'EntryTemplatesGroup')
    entry_templates.text = 'AAAAAAAAAAAAAAAAAAAAAA=='

    entry_templates_changed = ET.SubElement(meta, 'EntryTemplatesGroupChanged')
    entry_templates_changed.text = timestamp

    history_max_items = ET.SubElement(meta, 'HistoryMaxItems')
    history_max_items.text = '10'

    history_max_size = ET.SubElement(meta, 'HistoryMaxSize')
    history_max_size.text = '6291456'

    ET.SubElement(meta, 'Binaries')
    ET.SubElement(meta, 'CustomData')

    root_elem = ET.SubElement(root, 'Root')
    group = ET.SubElement(root_elem, 'Group')

    group_uuid = ET.SubElement(group, 'UUID')
    group_uuid.text = generate_uuid()

    group_name = ET.SubElement(group, 'Name')
    if name:
        group_name.text = f'Firefox {name}'
    else:
        group_name.text = 'Firefox Passwords'

    group_notes = ET.SubElement(group, 'Notes')
    group_notes.text = ''

    icon_id = ET.SubElement(group, 'IconID')
    icon_id.text = '48'

    times = ET.SubElement(group, 'Times')
    ET.SubElement(times, 'LastModificationTime').text = timestamp
    ET.SubElement(times, 'CreationTime').text = timestamp
    ET.SubElement(times, 'LastAccessTime').text = timestamp
    ET.SubElement(times, 'ExpiryTime').text = '4001-01-01T00:00:00Z'
    ET.SubElement(times, 'Expires').text = 'False'
    ET.SubElement(times, 'UsageCount').text = '0'
    ET.SubElement(times, 'LocationChanged').text = timestamp

    ET.SubElement(group, 'IsExpanded').text = 'True'
    ET.SubElement(group, 'DefaultAutoTypeSequence')
    ET.SubElement(group, 'EnableAutoType').text = 'null'
    ET.SubElement(group, 'EnableSearching').text = 'null'
    ET.SubElement(group, 'LastTopVisibleEntry').text = 'AAAAAAAAAAAAAAAAAAAAAA=='

    with open(csv_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)

        for row in reader:
            url = row.get('url', '')
            username = row.get('username', '')
            password = row.get('password', '')
            http_realm = row.get('httpRealm', '')
            form_action = row.get('formActionOrigin', '')

            entry = ET.SubElement(group, 'Entry')

            entry_uuid = ET.SubElement(entry, 'UUID')
            entry_uuid.text = generate_uuid()

            ET.SubElement(entry, 'IconID').text = '0'
            ET.SubElement(entry, 'ForegroundColor')
            ET.SubElement(entry, 'BackgroundColor')
            ET.SubElement(entry, 'OverrideURL')
            ET.SubElement(entry, 'Tags')

            entry_times = ET.SubElement(entry, 'Times')
            ET.SubElement(entry_times, 'LastModificationTime').text = timestamp
            ET.SubElement(entry_times, 'CreationTime').text = timestamp
            ET.SubElement(entry_times, 'LastAccessTime').text = timestamp
            ET.SubElement(entry_times, 'ExpiryTime').text = '4001-01-01T00:00:00Z'
            ET.SubElement(entry_times, 'Expires').text = 'False'
            ET.SubElement(entry_times, 'UsageCount').text = '0'
            ET.SubElement(entry_times, 'LocationChanged').text = timestamp

            title_string = ET.SubElement(entry, 'String')
            title_key = ET.SubElement(title_string, 'Key')
            title_key.text = 'Title'
            title_value = ET.SubElement(title_string, 'Value')
            title_value.text = extract_domain(url)

            username_string = ET.SubElement(entry, 'String')
            username_key = ET.SubElement(username_string, 'Key')
            username_key.text = 'UserName'
            username_value = ET.SubElement(username_string, 'Value')
            username_value.text = username

            password_string = ET.SubElement(entry, 'String')
            password_key = ET.SubElement(password_string, 'Key')
            password_key.text = 'Password'
            password_value = ET.SubElement(password_string, 'Value')
            password_value.set('ProtectInMemory', 'True')
            password_value.text = password

            url_string = ET.SubElement(entry, 'String')
            url_key = ET.SubElement(url_string, 'Key')
            url_key.text = 'URL'
            url_value = ET.SubElement(url_string, 'Value')
            url_value.text = url

            notes_string = ET.SubElement(entry, 'String')
            notes_key = ET.SubElement(notes_string, 'Key')
            notes_key.text = 'Notes'
            notes_value = ET.SubElement(notes_string, 'Value')
            notes_parts = []
            if http_realm:
                notes_parts.append(f"HTTP Realm: {http_realm}")
            if form_action:
                notes_parts.append(f"Form Action: {form_action}")
            notes_value.text = '\n'.join(notes_parts) if notes_parts else ''

            auto_type = ET.SubElement(entry, 'AutoType')
            ET.SubElement(auto_type, 'Enabled').text = 'True'
            ET.SubElement(auto_type, 'DataTransferObfuscation').text = '0'

            ET.SubElement(entry, 'History')

    ET.SubElement(root_elem, 'DeletedObjects')

    xml_str = minidom.parseString(ET.tostring(root, encoding='utf-8')).toprettyxml(
        indent='  ', encoding='utf-8'
    )

    with open(xml_file, 'wb') as f:
        f.write(xml_str)

    print(f"Converted {csv_file} to {xml_file}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Convert Firefox CSV password export to KeePass XML format'
    )
    parser.add_argument(
        '--input', '-i',
        required=True,
        help='Input Firefox CSV file'
    )
    parser.add_argument(
        '--output', '-o',
        required=True,
        help='Output KeePass XML file'
    )
    parser.add_argument(
        '--name', '-n',
        help='Name suffix for database and group (e.g., "Work" -> "Firefox Work")'
    )

    args = parser.parse_args()

    try:
        create_keepass_xml(args.input, args.output, args.name)
    except FileNotFoundError:
        print(f"Error: File '{args.input}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
