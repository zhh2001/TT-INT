"""配置 BMv2 上送到控制器的克隆会话"""

import subprocess

from p4net.network import RunningSwitch

CPU_PORT = 510


def configure_cpu_mirror(switch: RunningSwitch, session: int) -> None:
    cli = subprocess.run(
        ["simple_switch_CLI", "--thrift-port", str(switch.bmv2.thrift_port)],
        input=f"mirroring_add {session} {CPU_PORT}\nmirroring_get {session}\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    if f"MirroringSessionConfig(port={CPU_PORT}," not in cli.stdout:
        raise RuntimeError(f"配置 {switch.name} 克隆会话 {session} 失败\n{cli.stdout}{cli.stderr}")
