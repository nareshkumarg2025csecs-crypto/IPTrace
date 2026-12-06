import os
from functools import lru_cache

import firebase_admin
from firebase_admin import credentials
from firebase_admin import firestore


@lru_cache(maxsize=1)
def get_firestore_client(project_id):
    try:
        firebase_admin.get_app()
    except ValueError:
        credential_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
        options = {"projectId": project_id}
        credential = credentials.Certificate(credential_path) if credential_path else None
        firebase_admin.initialize_app(credential=credential, options=options)
    return firestore.client()
