package com.recoverycli;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.graphics.Color;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Backing list + row view for discovered recovery-capable devices. */
final class DeviceListAdapter extends BaseAdapter {

    static final class Entry {
        final BluetoothDevice device;
        int rssi;
        Entry(BluetoothDevice device, int rssi) { this.device = device; this.rssi = rssi; }
    }

    private final Context context;
    private final List<Entry> entries = new ArrayList<>();
    private BluetoothDevice selected;

    DeviceListAdapter(Context context) { this.context = context; }

    void clear() { entries.clear(); selected = null; notifyDataSetChanged(); }

    /** Adds a newly seen device, or updates RSSI if already known. Returns true if newly added. */
    boolean upsert(BluetoothDevice device, int rssi) {
        for (Entry e : entries) {
            if (e.device.getAddress().equals(device.getAddress())) {
                e.rssi = rssi;
                notifyDataSetChanged();
                return false;
            }
        }
        entries.add(new Entry(device, rssi));
        if (selected == null) selected = device;
        notifyDataSetChanged();
        return true;
    }

    BluetoothDevice getSelected() { return selected; }
    void setSelected(BluetoothDevice device) { selected = device; notifyDataSetChanged(); }

    @Override public int getCount() { return entries.size(); }
    @Override public Object getItem(int position) { return entries.get(position); }
    @Override public long getItemId(int position) { return position; }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        Entry entry = entries.get(position);
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(32, 24, 32, 24);
        row.setGravity(Gravity.CENTER_VERTICAL);
        boolean isSelected = entry.device.equals(selected);
        row.setBackgroundColor(isSelected ? Color.parseColor("#1E3A5F") : Color.parseColor("#161B22"));

        TextView address = new TextView(context);
        String addr;
        try { addr = entry.device.getAddress(); } catch (SecurityException e) { addr = "(unknown)"; }
        address.setText(addr);
        address.setTextColor(Color.parseColor("#F8FAFC"));
        address.setTextSize(15);
        LinearLayout.LayoutParams addressParams = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(address, addressParams);

        TextView rssi = new TextView(context);
        rssi.setText(entry.rssi + " dBm");
        rssi.setTextColor(Color.parseColor("#94A3B8"));
        rssi.setTextSize(13);
        row.addView(rssi);

        return row;
    }
}
