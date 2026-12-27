"""Bring another copy of the same vault into this one, entry by entry.

The newest edit of an entry wins and the other version goes to its history. A
move or a deletion counts when it is newer than what it undoes. Every choice
depends only on the two copies, never on which side asks, so copies that merge
each other end up the same.
"""
import base64
from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID

from lxml import etree

NEVER = datetime.min.replace(tzinfo=timezone.utc)
MODIFIED = 'Times/LastModificationTime'
MOVED = 'Times/LocationChanged'
BIN = 'Meta/RecycleBinUUID'
BIN_CHANGED = 'Meta/RecycleBinChanged'
# Not part of what a node says: its age, its children and how an app shows it.
ASIDE = {'Times', 'History', 'Entry', 'Group', 'IsExpanded', 'LastTopVisibleEntry'}


def when(vault, node, path):
    text = node.findtext(path)
    return vault._decode_time(text) if text else NEVER


def uid(node):
    return UUID(bytes=base64.b64decode(node.findtext('UUID')))


def shape(vault, node):
    # Attachment numbers are private to each file. Compare the bytes.
    if node.get('Ref') is not None:
        return node.tag, vault.binaries[int(node.get('Ref'))].hex(), ()
    children = [shape(vault, child) for child in node if isinstance(child.tag, str)]
    return node.tag, '' if children else node.text or '', tuple(sorted(children))


def version(vault, node):
    says = [shape(vault, child) for child in node if isinstance(child.tag, str) and child.tag not in ASIDE]
    expiry = [node.findtext('Times/' + field) or '' for field in ('Expires', 'ExpiryTime')]
    return when(vault, node, MODIFIED), tuple(sorted(says)), tuple(expiry)


def nodes(vault, tag):
    return {uid(node): node for node in vault.tree.getroot().find('Root').iter(tag)
            if node.getparent().tag != 'History'}


def place(vault, node):
    parent = node.getparent()
    return when(vault, node, MOVED), str(uid(parent)) if parent.tag == 'Group' else ''


def tombstones(vault):
    found = {}
    for item in vault.tree.getroot().iterfind('Root/DeletedObjects/DeletedObject'):
        found[uid(item)] = max(found.get(uid(item), NEVER), when(vault, item, 'DeletionTime'))
    return found


def recycle_bin(vault):
    root = vault.tree.getroot()
    return when(vault, root, BIN_CHANGED), root.findtext(BIN) or ''


def snapshot(vault):
    """Everything a merge carries, for comparing two copies."""
    return (
        {key: (place(vault, node), version(vault, node),
               sorted(version(vault, old) for old in node.iterfind('History/Entry')))
         for key, node in nodes(vault, 'Entry').items()},
        {key: (place(vault, node), version(vault, node)) for key, node in nodes(vault, 'Group').items()},
        tombstones(vault),
        recycle_bin(vault),
    )


def copied(vault, other, node, without):
    copy = deepcopy(node)
    for child in [child for child in copy if child.tag in without]:
        copy.remove(child)
    for value in copy.iter('Value'):
        if value.get('Ref') is not None:
            data = other.binaries[int(value.get('Ref'))]
            held = vault.binaries
            value.set('Ref', str(held.index(data) if data in held else vault.add_binary(data)))
    return copy


def adopt(vault, mine, other, theirs, keep):
    for child in [child for child in mine if child.tag not in keep]:
        mine.remove(child)
    for at, child in enumerate(list(copied(vault, other, theirs, keep))):
        mine.insert(at, child)


def move(vault, mine, other, theirs, groups):
    here, there = place(vault, mine), place(other, theirs)
    if there <= here:
        return here[0]
    if there[1]:
        parent = groups[UUID(there[1])]
        # Two groups each moved into the other: leave both where they are.
        if parent is not mine and mine not in parent.iterancestors():
            parent.append(mine)
    return there[0]


def moved_at(vault, node, time):
    field = node.find(MOVED)
    if field is not None and time != NEVER:
        field.text = vault._encode_time(time)


def merge_entry(vault, mine, other, theirs):
    here, there = version(vault, mine), version(other, theirs)
    newest = max(here, there)
    past = {}
    for source, node, head in (vault, mine, here), (other, theirs, there):
        for old in node.iterfind('History/Entry'):
            past.setdefault(version(source, old), (source, old))
        if head[1:] != newest[1:]:
            past.setdefault(head, (source, node))
    past.pop(newest, None)
    past = [copied(vault, source, node, {'History'}) for _, (source, node) in sorted(past.items(), key=lambda p: p[0])]
    if newest != here:
        adopt(vault, mine, other, theirs, {'History'})
    history = mine.find('History')
    if history is not None:
        mine.remove(history)
    if past:
        history = etree.SubElement(mine, 'History')
        history.extend(past)


def merge(vault, other):
    """Merge `other` into `vault` in memory. True if `vault` changed."""
    before = snapshot(vault)
    root, theirs_root = vault.tree.getroot(), other.tree.getroot()
    if uid(root.find('Root/Group')) != uid(theirs_root.find('Root/Group')):
        raise ValueError('not a copy of this vault')

    # A parent comes before its children, so it is always here already.
    groups = nodes(vault, 'Group')
    for key, theirs in nodes(other, 'Group').items():
        mine = groups.get(key)
        if mine is None:
            groups[key] = copied(vault, other, theirs, {'Entry', 'Group'})
            groups[uid(theirs.getparent())].append(groups[key])
            continue
        time = move(vault, mine, other, theirs, groups)
        if version(other, theirs) > version(vault, mine):
            adopt(vault, mine, other, theirs, {'Entry', 'Group'})
        moved_at(vault, mine, time)

    entries = nodes(vault, 'Entry')
    for key, theirs in nodes(other, 'Entry').items():
        mine = entries.get(key)
        if mine is None:
            groups[uid(theirs.getparent())].append(copied(vault, other, theirs, set()))
            continue
        time = move(vault, mine, other, theirs, groups)
        merge_entry(vault, mine, other, theirs)
        moved_at(vault, mine, time)

    if recycle_bin(other) > recycle_bin(vault):
        for path in BIN, BIN_CHANGED:
            root.find(path).text = theirs_root.findtext(path)
    bury(vault, tombstones(other))
    return snapshot(vault) != before


def last_change(vault, node):
    return max(when(vault, node, MODIFIED), when(vault, node, MOVED))


def remove_entry(vault, entry):
    # A rapid rotation can put the modification time ahead of the clock.
    deleted = max(datetime.now(timezone.utc), last_change(vault, entry._element))
    bury(vault, {entry.uuid: deleted})


def bury(vault, theirs):
    held = vault.tree.getroot().find('Root/DeletedObjects')
    if held is None:
        held = etree.SubElement(vault.tree.getroot().find('Root'), 'DeletedObjects')
    mine = tombstones(vault)
    for key, time in theirs.items():
        if time > mine.get(key, NEVER):
            item = etree.SubElement(held, 'DeletedObject')
            etree.SubElement(item, 'UUID').text = base64.b64encode(key.bytes).decode()
            etree.SubElement(item, 'DeletionTime').text = vault._encode_time(time)
            mine[key] = time

    def dead(key, node):
        return key in mine and mine[key] >= last_change(vault, node)

    for key, node in nodes(vault, 'Entry').items():
        if dead(key, node):
            node.getparent().remove(node)
    # Innermost first. A group that still holds something stays.
    for key, node in reversed(nodes(vault, 'Group').items()):
        if dead(key, node) and node.find('Entry') is None and node.find('Group') is None:
            node.getparent().remove(node)
