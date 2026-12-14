from django.conf import settings


def safevoice_globals(request):
    return {
        "SAFEVOICE_ENABLE_SECURITY_DEMO": getattr(settings, "SAFEVOICE_ENABLE_SECURITY_DEMO", False),
    }
