import sys
import tarfile
import tempfile
import zipfile


def unsafe_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp())
    tar.close()


def unsafe_extract_handler(filename):
    tar = tarfile.open(filename)
    for member in tar.getmembers():
        tar.extract(member, path=tempfile.mkdtemp())
    tar.close()


def filter_data_extract_handler(filename):
    tar = tarfile.open(filename)
    for member in tar.getmembers():
        tar.extract(member, path=tempfile.mkdtemp(), filter="data")
    tar.close()


def unrelated_zip_extract_handler(filename):
    with zipfile.ZipFile(filename) as zf:
        zf.extract("member.txt", path=tempfile.mkdtemp())


def managed_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), members=members_filter(tar))
    tar.close()


def filter_data_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), filter="data")
    tar.close()


def filter_fully_trusted_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), filter="fully_trusted")
    tar.close()


def list_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), members=[])
    tar.close()


def provided_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tarfile.extractall(path=tempfile.mkdtemp(), members=tar)
    tar.close()


def members_filter(tarfile):
    result = []
    for member in tarfile.getmembers():
        if '../' in member.name:
            print('Member name container directory traversal sequence')
            continue
        elif (member.issym() or member.islnk()) and ('../' in member.linkname):
            print('Symlink to external resource')
            continue
        result.append(member)
    return result


if __name__ == "__main__":
    if len(sys.argv) > 1:
        filename = sys.argv[1]
        unsafe_archive_handler(filename)
        managed_members_archive_handler(filename)
        filter_data_archive_handler(filename)
        filter_fully_trusted_archive_handler(filename)
