"""File types and shared notices."""

from __future__ import annotations



from stego import (
    AUDIO_EXTS,
    MP4_CONTAINER_EXTS,
    VIDEO_EXTS,
)


IMAGE_FILE_EXTENSIONS = (".jpeg", ".jpg", ".png")


AUDIO_FILE_EXTENSIONS = tuple(sorted(AUDIO_EXTS | MP4_CONTAINER_EXTS))


VIDEO_FILE_EXTENSIONS = tuple(sorted(VIDEO_EXTS | MP4_CONTAINER_EXTS))


VIDEO_FRAME_FILE_EXTENSIONS = tuple(sorted(VIDEO_EXTS))


SUPPORTED_FILE_EXTENSIONS = tuple(
    sorted(
        set(IMAGE_FILE_EXTENSIONS)
        | set(AUDIO_FILE_EXTENSIONS)
        | set(VIDEO_FILE_EXTENSIONS)
        | {".pdf"}
    )
)


PORTABLE_DECODER_CREDENTIAL_NOTICE = (
    "Portable archives never store credentials. The decoder prompts for a password "
    "or PRNG key when needed."
)
