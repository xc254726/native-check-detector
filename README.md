# Native Check

一个用于学习 Android 环境完整性检测的最小项目骨架。

## 定位与边界

- **用途**：Android 环境检测的学习与设备自查（Root / Hook / 模拟器 / 系统状态）。
- **非用途**：本工具不提供任何绕过、隐藏或修改系统的方法；检测结果不构成安全认证，不用于风控对抗。
- **隐私**：所有检测在本地完成，不联网、不上传任何数据。

## 当前进度（MVP）

| 检测项 | 分类 | 判据 |
| --- | --- | --- |
| Root 管理器 | Root | 包可见性对照已知包名表 |
| SU 二进制 | Root | 常见路径存在性 |
| Bootloader 状态 | 系统 | ro.boot.* 属性族 |
| SELinux 状态 | 系统 | /sys/fs/selinux/enforce |
| 模拟器环境 | 环境 | 特征设备节点 + 构建指纹 |

## 结构

```
app/src/main/java/com/example/nativecheck/
├── Model.kt          Finding / Check / CheckRegistry / Scanner
├── MainActivity.kt   扫描页
└── checks/           每个检测项一个文件
```

新增检测项：在 `checks/` 下新建 `Check` 实现，并加入 `CheckRegistry.checks`。

## 构建

需要 Android Studio（或 Android SDK + JDK 17）。首次构建会自动生成 gradle wrapper：

```bash
gradle wrapper && ./gradlew assembleDebug
```

## 免责声明

检测结果仅供参考，可能存在误报或漏报。请在 issue 中附上设备型号、系统版本与检测项证据，便于修正。

## License

MIT
