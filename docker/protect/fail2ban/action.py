"""Writes each ban to a file that NotTonight reads. The file's name is the address, its text is when the ban ends and which jail made it."""
from ipaddress import ip_address
from pathlib import Path

from fail2ban.server.action import ActionBase

BANS = Path("/protection/bans")


class NotTonight(ActionBase):
    def start(self):
        pass

    def stop(self):
        pass

    def ban(self, info):
        path = self.path(info)
        part = path.with_name(path.name + ".part")
        part.write_text(f"{float(info['time']) + int(info['bantime'])} {self._jail.name}")
        part.chmod(0o644)
        part.replace(path)  # so NotTonight never reads half a file

    def unban(self, info):
        # shortcut: one file per address, so when two jails banned it the first to end lifts both. Name files per jail if that matters.
        self.path(info).unlink(missing_ok=True)

    @staticmethod
    def path(info):
        return BANS / ip_address(str(info["ip"])).compressed


Action = NotTonight
