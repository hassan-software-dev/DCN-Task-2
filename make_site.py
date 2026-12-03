#!/usr/bin/env python3
"""
Build the GitHub Pages copy of the dashboard in docs/ (served at
https://<user>.github.io/<repo>/ when Pages is set to "main branch, /docs folder").
Copies the dashboard page; keeps docs/session.json (the recorded session) as it is.
    python3 make_site.py
"""
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(HERE, 'docs')
os.makedirs(DOCS, exist_ok=True)
shutil.copy(os.path.join(HERE, 'sflow-app', 'ddos-dashboard', 'html', 'index.html'),
            os.path.join(DOCS, 'index.html'))
open(os.path.join(DOCS, '.nojekyll'), 'w').close()       # serve files as they are
print('docs/index.html updated%s' % ('' if os.path.exists(os.path.join(DOCS, 'session.json'))
                                    else '  (no docs/session.json yet: run record_demo.py)'))
