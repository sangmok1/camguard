# CamGuard 🛡️

숨은 카메라·전자기기 탐지 앱 (개인 프라이버시 점검용). Capacitor 기반으로 **같은 웹 UI**를 웹/안드로이드에서 공유합니다.

> ⚠️ 본 도구는 개인의 프라이버시 보호(불법촬영 점검) 목적입니다. 타인의 기기·통신을 무단으로 침해/감청하는 용도로 사용하지 마세요.

## 기능

| 기능 | 원리 | 웹 | Android 앱 | iOS |
|---|---|:--:|:--:|:--:|
| 🔦 **렌즈 반사 스캐너** | 플래시 + 카메라로 렌즈 정반사(glint) 탐지 | ✅ | ✅ | ✅(플래시 수동) |
| 🧲 **자기장 탐지기** | 마그네토미터로 전자회로 자기장 이상 감지 | ✅ | ✅ | ❌ |
| 🔌 **네트워크 스캔** | 서브넷 호스트 탐지 + 카메라 포트 프로빙 + OUI 벤더 | ❌ | ✅ | ⚠️ 제한 |

세 방식은 서로 다른 구멍을 메웁니다 — **광학**(렌즈), **전자**(자기장), **네트워크**(스캔). 네트워크를 안 쓰고 SD카드에만 녹화하는 몰카는 렌즈/자기장으로만 탐지됩니다.

## 빌드 (Android APK)

```bash
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
export ANDROID_HOME="$HOME/Library/Android/sdk"
npx cap sync android
cd android && ./gradlew assembleDebug
# → android/app/build/outputs/apk/debug/app-debug.apk
```

폰에 전송 후 "출처를 알 수 없는 앱" 허용하고 설치(사이드로드). 저장소에 올려둔 `CamGuard-debug.apk`를 바로 설치해도 됩니다.

## iOS (추후)

- Xcode.app + CocoaPods 설치 후 `npx cap add ios`
- Apple Team ID `469F7JUL9Q` (sangmok lee)로 서명 → 개발자 계정으로 1년 유효 설치
- 자기장 미지원, 네트워크 스캔은 멀티캐스트 제약으로 반쪽

## 보안

- 위치 권한 **사용 안 함** (와이파이 스캔에 흔히 요구되는 FINE_LOCATION 미사용)
- `allowBackup=false` + data-extraction-rules로 백업/기기전송 추출 차단
- 엄격한 CSP (외부 로드 전면 차단, 완전 오프라인 동작)
- 모든 스캔은 **기기 내부에서만** 수행, 외부 전송 없음

## 한계

- 네트워크 스캔은 **네트워크를 쓰는 IP캠만** 탐지 (SD카드 녹화형은 못 잡음 → 렌즈/자기장 병행)
- Android 10+ 에서는 보안정책상 MAC/제조사가 가려질 수 있어 포트 기준으로 판정
- 100% 탐지가 아니라 **의심 지점 좁히기** 도구
