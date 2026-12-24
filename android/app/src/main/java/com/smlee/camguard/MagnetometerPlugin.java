package com.smlee.camguard;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * Native magnetometer (TYPE_MAGNETIC_FIELD) streaming.
 * The WebView does not expose the Generic Sensor API `Magnetometer`,
 * so we read the sensor natively and push readings to JS via notifyListeners.
 */
@CapacitorPlugin(name = "Magnet")
public class MagnetometerPlugin extends Plugin implements SensorEventListener {

    private SensorManager sm;
    private Sensor sensor;
    private boolean running = false;

    @PluginMethod
    public void available(PluginCall call) {
        ensure();
        JSObject r = new JSObject();
        r.put("available", sensor != null);
        call.resolve(r);
    }

    @PluginMethod
    public void start(PluginCall call) {
        ensure();
        if (sensor == null) { call.reject("no_magnetometer"); return; }
        if (!running) {
            sm.registerListener(this, sensor, SensorManager.SENSOR_DELAY_UI);
            running = true;
        }
        call.resolve();
    }

    @PluginMethod
    public void stop(PluginCall call) {
        if (running && sm != null) {
            sm.unregisterListener(this);
            running = false;
        }
        call.resolve();
    }

    private void ensure() {
        if (sm == null) {
            sm = (SensorManager) getContext().getSystemService(Context.SENSOR_SERVICE);
            if (sm != null) sensor = sm.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD);
        }
    }

    @Override
    public void onSensorChanged(SensorEvent e) {
        float x = e.values[0], y = e.values[1], z = e.values[2];
        double mag = Math.sqrt(x * x + y * y + z * z);
        JSObject data = new JSObject();
        data.put("x", x);
        data.put("y", y);
        data.put("z", z);
        data.put("mag", mag);
        notifyListeners("reading", data);
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) { }

    @Override
    protected void handleOnDestroy() {
        if (running && sm != null) sm.unregisterListener(this);
    }
}
