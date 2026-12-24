package com.smlee.camguard;

import android.content.Context;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * Native flashlight/torch control via CameraManager.setTorchMode.
 * The WebView's getUserMedia torch constraint is unreliable on Android,
 * so we drive the flash LED directly. Works without opening a camera session.
 */
@CapacitorPlugin(name = "Torch")
public class TorchPlugin extends Plugin {

    private String backFlashId = null;

    private String resolveId() {
        if (backFlashId != null) return backFlashId;
        CameraManager cm = (CameraManager) getContext().getSystemService(Context.CAMERA_SERVICE);
        try {
            String firstWithFlash = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics c = cm.getCameraCharacteristics(id);
                Boolean hasFlash = c.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                Integer facing = c.get(CameraCharacteristics.LENS_FACING);
                if (Boolean.TRUE.equals(hasFlash)) {
                    if (firstWithFlash == null) firstWithFlash = id;
                    if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                        backFlashId = id;
                        return id;
                    }
                }
            }
            backFlashId = firstWithFlash;
        } catch (Exception ignored) {}
        return backFlashId;
    }

    @PluginMethod
    public void available(PluginCall call) {
        JSObject r = new JSObject();
        r.put("available", resolveId() != null);
        call.resolve(r);
    }

    @PluginMethod
    public void set(PluginCall call) {
        boolean on = Boolean.TRUE.equals(call.getBoolean("on", false));
        String id = resolveId();
        if (id == null) { call.reject("no_flash"); return; }
        CameraManager cm = (CameraManager) getContext().getSystemService(Context.CAMERA_SERVICE);
        try {
            cm.setTorchMode(id, on);
            JSObject r = new JSObject();
            r.put("on", on);
            call.resolve(r);
        } catch (Exception e) {
            // typically CameraAccessException when the camera is held by another session
            call.reject("torch_fail: " + e.getMessage());
        }
    }
}
