"""One isolated copy per invocation. Never execute user SQL or accept a filesystem path."""
import os
import stat
import json
import math
import re
import sqlite3
import sys

MAX_BYTES = 32 << 20
MAX_COLS = 16
MAX_TABLES = 32
PAGE = 20


class Invalid(Exception):
    pass


def check(ok, code='invalid'):
    if not ok:
        raise Invalid(code)


def identifier(value):
    check(type(value) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,39}', value)
          and not value.lower().startswith('sqlite_') and value.lower() not in {'rowid', 'oid'}, 'name')
    return '"' + value + '"'


def schema(db, name):
    columns = db.execute('PRAGMA table_info('+identifier(name)+')').fetchall()
    check(2 <= len(columns) <= MAX_COLS+1 and columns[0][1:3] == ('id', 'INTEGER')
          and columns[0][5] == 1, 'integrity')
    result = []
    for _, key, dtype, _, _, pk in columns[1:]:
        identifier(key)
        check(dtype in ('TEXT', 'INTEGER', 'REAL') and pk == 0, 'integrity')
        result.append({'Name': key, 'Type': dtype})
    return result


def table_list(db):
    result = []
    for name, kind in db.execute("SELECT name,type FROM sqlite_schema ORDER BY name COLLATE NOCASE"):
        check(kind == 'table', 'integrity')
        identifier(name)
        result.append(name)
    check(len(result) <= MAX_TABLES, 'capacity')
    return result


def values(items, columns):
    check(type(items) is dict and set(items) == {c['Name'] for c in columns}, 'fields')
    out = []
    for col in columns:
        value, kind = items[col['Name']], col['Type']
        check(isinstance(value, str) and len(value.encode('utf-8')) <= 4096 and '\0' not in value, 'fields')
        if kind == 'INTEGER':
            check(re.fullmatch(r'-?(?:[1-9]\d{0,14}|0)', value, re.ASCII), 'number')
            value = int(value)
        elif kind == 'REAL':
            check(re.fullmatch(r'-?\d{1,15}(?:\.\d{1,15})?(?:[eE][+-]?\d{1,3})?', value, re.ASCII), 'number')
            value = float(value)
            check(math.isfinite(value), 'number')
        out.append(value)
    return out


def change(db, msg, names):
    action = msg['Action']
    name = msg['Table']
    table = identifier(name)
    if action == 'create':
        check(len(names) < MAX_TABLES, 'capacity')
        check(name.lower() not in {n.lower() for n in names}, 'exists')
        columns = msg['Columns']
        check(type(columns) is list and 1 <= len(columns) <= MAX_COLS, 'fields')
        fields = ['"id" INTEGER PRIMARY KEY']
        used = {'id'}
        for col in columns:
            key = identifier(col['Name'])
            check(col['Name'].lower() not in used, 'exists')
            used.add(col['Name'].lower())
            dtype = col['Type']
            check(dtype in ('TEXT','INTEGER','REAL'), 'fields')
            fields.append(key+' '+dtype+' NOT NULL')
        db.execute('CREATE TABLE '+table+' ('+', '.join(fields)+')')
        return
    check(name in names, 'missing')
    columns = schema(db, name)
    if action in ('update','delete'):
        row = msg['Row']
        check(type(row) is int and 1 <= row < (1 << 53), 'missing')
        if action == 'delete':
            check(msg.get('Confirm') == str(row), 'confirm')
            cursor = db.execute('DELETE FROM '+table+' WHERE "id" = ?', [row])
        else:
            params = values(msg['Values'], columns)
            assignments = ','.join(identifier(c['Name'])+' = ?' for c in columns)
            cursor = db.execute('UPDATE '+table+' SET '+assignments+' WHERE "id" = ?', params+[row])
        check(cursor.rowcount == 1, 'missing')
    elif action == 'insert':
        params = values(msg['Values'], columns)
        db.execute('INSERT INTO '+table+' VALUES(NULL,'+','.join('?' for _ in columns)+')', params)
    elif action == 'drop':
        check(msg.get('Confirm') == name, 'confirm')
        db.execute('DROP TABLE '+table)
    else:
        raise Invalid('invalid')


def run(command):
    check(sys.version_info >= (3,9) and sqlite3.sqlite_version_info >= (3,31,0), 'missing-runtime')
    if command['Action'] == 'probe':
        return {'Runtime':sqlite3.sqlite_version}
    info = os.stat('site.sqlite', follow_symlinks=False)
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_BYTES, 'integrity')
    db = sqlite3.connect('file:site.sqlite?mode=rw', uri=True)
    try:
        db.execute('PRAGMA journal_mode = MEMORY')
        db.execute('PRAGMA cache_size = -2048')
        db.execute('PRAGMA mmap_size = 0')
        db.execute('PRAGMA trusted_schema = OFF')
        db.execute('PRAGMA temp_store = MEMORY')
        db.execute('PRAGMA cell_size_check = ON')
        db.execute('PRAGMA max_page_count='+str(MAX_BYTES // db.execute('PRAGMA page_size').fetchone()[0]))
        tables = table_list(db)
        if command['Action'] != 'read':
            with db:
                change(db, command, tables)
            tables = table_list(db)
            if command['Action'] in ('drop','delete'):
                db.execute('VACUUM')
        check(db.execute('PRAGMA quick_check(1)').fetchall() == [('ok',)], 'integrity')
        selected = command['Table']
        if selected and selected not in tables and command['Action'] != 'drop':
            raise Invalid('missing')
        if not selected or selected not in tables:
            selected = tables[0] if tables else ''
        columns, rows, total, offset = [], [], 0, command.get('Offset', 0)
        check(type(offset) is int and 0 <= offset <= MAX_BYTES and offset % PAGE == 0)
        if selected:
            table = identifier(selected)
            columns = schema(db, selected)
            total = db.execute('SELECT count(*) FROM '+table).fetchone()[0]
            offset = min(offset, max(0, (total-1)//PAGE*PAGE))
            for record in db.execute('SELECT * FROM '+table+' ORDER BY "id" DESC LIMIT ? OFFSET ?', (PAGE,offset)):
                rows.append({'ID':record[0], 'Values':{c['Name']:str(v) for c,v in zip(columns,record[1:])}})
        result = {'Tables':tables, 'Selected':selected, 'Columns':columns,'Rows':rows,'Offset':offset,'Total':total}
        return result
    finally:
        db.close()


try:
    reply = run(json.load(sys.stdin))
except Invalid as exc:
    reply = {'Error':str(exc)}
except (sqlite3.Error, ValueError, KeyError, TypeError, OverflowError):
    reply = {'Error':'invalid'}
print(json.dumps(reply, separators=(',', ':'), ensure_ascii=True, allow_nan=False))
