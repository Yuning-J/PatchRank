"""Include runtime inventories in wheels without a second source copy."""
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


SCENARIOS = [Path("data/scenarios") / f"{stem}.json" for stem in (
    "es_enterprise", "s1_openplc", "s2_network_np", "s3_ics_scada", "s4_cloud_boutique",
)]


class BuildPy(build_py):
    def get_source_files(self):
        # Source distributions also need the inputs for a subsequent wheel build.
        return super().get_source_files() + [str(path) for path in SCENARIOS]

    def run(self):
        super().run()
        target = Path(self.build_lib) / "vulrg" / "_scenarios"
        self.mkpath(str(target))
        (target / "__init__.py").write_bytes(b"")
        for path in SCENARIOS:
            self.copy_file(str(path), str(target / path.name))


setup(cmdclass={"build_py": BuildPy})
