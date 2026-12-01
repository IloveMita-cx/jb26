# jb26 链的交叉编译（需要 macOS + Xcode command line tools）
#
#   make            # 出 arm64e 可执行文件（链本体）
#   make probe      # 出 zone 探测工具（stage2 前置，不触发 UAF）
#   make app        # 打成 Payload/jb26.app，可直接侧载
#   make clean
#
# 侧载方式见 ../README.md；签名用免费开发者证书即可（7 天有效期，到期重签）。

SDK        ?= $(shell xcrun --sdk iphoneos --show-sdk-path)
TARGET     ?= arm64e-apple-ios17.0
CLANG      ?= xcrun -sdk iphoneos clang
CFLAGS     := -target $(TARGET) -isysroot $(SDK) -O2 -fobjc-arc -Wall \
              -Wno-unused-parameter -I.
LDFLAGS    := -framework IOKit
SRC        := main.c aks.c kread.c patch.c
BIN        := jb26
PROBE      := jb26probe

.PHONY: all probe app clean check

all: $(BIN)

$(BIN): $(SRC) exploit.h
	$(CLANG) $(CFLAGS) $(SRC) -o $@ $(LDFLAGS)
	@echo "→ $(BIN)  (arm64e, min iOS 17.0)"

probe: $(PROBE)

$(PROBE): zone_probe.c
	$(CLANG) $(CFLAGS) zone_probe.c -o $@ $(LDFLAGS)
	@echo "→ $(PROBE)  运行: ./$(PROBE) | tee /var/mobile/Documents/zone.jsonl"

app: $(BIN)
	rm -rf Payload
	mkdir -p Payload/jb26.app
	cp $(BIN) Payload/jb26.app/
	cp Info.plist offsets.json Payload/jb26.app/ 2>/dev/null || true
	codesign --force --sign "-" --entitlements entitlements.plist Payload/jb26.app
	@echo "→ Payload/jb26.app 已签名，用 Sideloadly / Xcode 装"

check:
	@echo "SDK=$(SDK)"
	@echo "TARGET=$(TARGET)"
	@ls -l $(SRC) zone_probe.c

clean:
	rm -rf $(BIN) $(PROBE) Payload *.o
