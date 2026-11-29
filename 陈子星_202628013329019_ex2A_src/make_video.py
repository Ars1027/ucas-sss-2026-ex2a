"""Build a narrated 1080p evidence review on Windows using Pillow, SAPI and FFmpeg."""
import csv
import math
import os
import subprocess
import sys
import tempfile
import wave
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from summarize import summarize

BASE = Path(__file__).resolve().parent
EV = BASE / "evidence"
FONTS = Path(os.environ["WINDIR"]) / "Fonts"
PAPER, INK, MUTED, GREEN, COPPER = "#faf8f2", "#152b35", "#4a6269", "#196c60", "#a2492e"
DARK, LIGHT = "#132e37", "#effaf6"


def say(text, path):
    env = dict(os.environ, NARRATION=text, OUTPUT_WAV=str(path))
    subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                    "Add-Type -AssemblyName System.Speech; "
                    "$s=New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                    "$s.SelectVoice('Microsoft Huihui Desktop'); $s.Rate=0; "
                    "$s.SetOutputToWaveFile($env:OUTPUT_WAV); $s.Speak($env:NARRATION); $s.Dispose()"],
                   env=env, check=True)
    with wave.open(str(path)) as sound:
        return sound.getnframes() / sound.getframerate()


def draw_slide(index, title, caption, body):
    im = Image.new("RGB", (1920, 1080), PAPER)
    d = ImageDraw.Draw(im)

    def label(x, y, text, size=40, color=INK, bold=False, mono=False):
        font = "consola.ttf" if mono else "msyhbd.ttc" if bold else "msyh.ttc"
        d.text((x, y), text, fill=color, font=ImageFont.truetype(str(FONTS / font), size), anchor="lt")

    label(100, 58, "软件与系统安全    /    实验 2A", 30, GREEN, True)
    label(1678, 60, f"{index + 1:02d} / 06", 30, MUTED, mono=True)
    d.line((100, 126, 1820, 126), fill="#aab9b8", width=2)
    label(100, 177, title, 73, INK, True)
    label(102, 292, caption, 38, MUTED)
    if index in (0, 1, 5):
        for row, (left, right) in enumerate(body):
            y = 426 + 130 * row
            d.line((100, y - 26, 1820, y - 26), fill="#c8d3cf", width=2)
            label(108, y, left, 41, GREEN, True)
            label(712, y + 2, right, 38)
    if index == 2:
        for col, (name, perms, lengths) in enumerate(body):
            x = 100 + 890 * col
            d.rounded_rectangle((x, 398, x + 828, 865), 24, fill=DARK)
            label(x + 40, 442, name, 41, LIGHT, True)
            for j, region in enumerate(("栈", "映像可写页")):
                y = 557 + 122*j
                label(x + 40, y, region, 35, LIGHT)
                label(x + 310, y, perms[j], 44, "#a1e0c9", mono=True)
                label(x + 530, y, lengths[j], 32, LIGHT, mono=True)
    if index == 3:
        for j, (value, meaning) in enumerate(body):
            x = 105 + j*575
            label(x, 475, value, 108, GREEN, True)
            label(x, 643, meaning, 36)
        label(105, 823, "GNU_STACK  声明读写；唯一 LOAD 段声明读、执行。", 35, MUTED)
    if index == 4:
        d.rounded_rectangle((100, 400, 1820, 842), 22, fill=DARK)
        label(154, 459, "verify_all.log", 34, "#a1e0c9", mono=True)
        for j, line in enumerate(body):
            label(154, 572 + 100*j, line, 40, LIGHT, mono=True)
    d.line((100, 960, 1820, 960), fill="#aab9b8", width=2)
    label(100, 998, "陈子星    ·    202628013329019", 26, MUTED)
    label(1020, 998, "github.com/Ars1027/ucas-sss-2026-ex2a", 27, MUTED, mono=True)
    return im


def main(output):
    counts = summarize(EV / "verify_all.log")
    with (EV / "mappings.csv").open(encoding="utf-8-sig") as f:
        maps = list(csv.DictReader(f))
    with (EV / "elf_summary.csv").open(encoding="utf-8") as f:
        elf = next(r for r in csv.DictReader(f) if r["sample"] == "smallest")
    panels = []
    for name in ("ret2shellcode", "ret2shellcode_nx"):
        rows = [next(r for r in maps if r["sample"] == name and r["region"] == area)
                for area in ("stack", "writable image mapping")]
        panels.append((name, [r["permissions"] for r in rows], [f'{int(r["bytes"])//1024} KiB' for r in rows]))
    lines = [s for s in (EV / "verify_all.log").read_text().splitlines() if s.startswith("[PASS] srop-")]
    slides = [
        ("栈溢出与内存保护", "六个课堂样本与一道自选题的归档实测结果",
         [("运行环境", "Ubuntu 22.04.5 LTS · x86-64"), ("课堂题", "32 位 ELF，涵盖四类案例"), ("自选题", "smallest，64 位 ELF，双方案比较")],
         "这次实验围绕一个问题展开：栈不可执行，能限制哪些行为？我先比较六个课堂样本，再用同一个六十四位程序，比较两种方案的验证结果。画面中的数据来自实验时保存的日志。"),
        ("12 项通过，包括 3 项预期故障", "依据每条记录的输出分类，再与验证器的总计核对",
         [(f'{counts["marker"]} 项回显', "输出包含约定标志 EX2A_PASS"), (f'{counts["expected_fault"]} 项预期故障', "目标页拒绝取指，符合用例判据"), ("验证器退出码  0", "12/12 cases passed")],
         "十二项通过，需要分开读。九项在终端出现约定标志。其余三项的目标恰好相反：验证数据页或栈能否拒绝执行。观察到预期的故障，这一项才算通过。"),
        ("哪一块内存具有执行权限？", "两次映射快照中的权限与区间长度，数据摘自 maps.txt", panels,
         "比较左右两张卡片。原始样本和变体的栈都是一百三十二千字节。左边的栈具有执行权限，右边的栈只有读写权限。再看下一行，两个样本的数据页都只有读写权限。这解释了为什么原始样本也会出现数据页执行故障。"),
        ("smallest 的初始内存布局", "静态 ELF 记录描述装载条件，进程权限还可能在运行期间变化",
         [(elf["file_bytes"]+" B", "整个文件"), (elf["program_headers"], "程序头"), (elf["load_segments"], "可装载段")],
         "自选题的程序只有四百零八字节。两个程序头分别描述可装载映像和栈属性。映像允许读和执行，栈声明读写。这个文件说明程序如何开始运行；之后是否申请新的执行权限，还需要另外观察。"),
        ("两种 SROP 方案均有实测回显", "同一样本、同一批次；以下为保留的两条原始验证记录", lines,
         "第一种方案关注进程执行，第二种方案关注运行期间的页权限调整。两条记录都出现了相同的终点标志。归档日志没有逐步的权限快照，也没有重复计时，因此这里比较两种机制和验证结果。"),
        ("按证据安排加固验收", "优先消除越界写入，再检查构建属性和服务权限",
         [("输入边界", "覆盖正常、满长与超长输入"), ("可执行页", "检查发布文件及运行期权限转换"), ("进程能力", "按服务职责审计执行请求，核对正常业务")],
         "修复应从输入边界开始，确认程序能正确处理容量边界和超长记录。然后检查发布文件的栈保护、地址随机化支持和栈执行权限。最后根据服务职责，分别审计进程执行请求与新增执行权限的请求。")
    ]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for i, (title, caption, body, voice) in enumerate(slides):
            img, wav, segment = [work / f"{i}.{suffix}" for suffix in ("png","wav","mp4")]
            draw_slide(i, title, caption, body).save(img)
            duration = math.ceil(say(voice, wav)) + 1
            subprocess.run(["ffmpeg","-loglevel","error","-y","-loop","1","-framerate","24","-i",str(img),
                            "-i",str(wav),"-af","adelay=400,apad","-t",str(duration),"-c:v","libx264",
                            "-threads","4","-preset","veryfast","-tune","stillimage","-crf","18","-pix_fmt","yuv420p",
                            "-c:a","aac","-ar","48000","-b:a","128k",str(segment)], check=True)
        (work/"list.txt").write_text("".join(f"file '{i}.mp4'\n" for i in range(len(slides))),encoding="ascii")
        subprocess.run(["ffmpeg","-loglevel","error","-y","-f","concat","-safe","0","-i",str(work/"list.txt"),
                        "-c","copy","-movflags","+faststart",str(output)],check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())

