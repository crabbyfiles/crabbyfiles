package com.crabbyfiles.browser;
import android.app.Activity; import android.graphics.Color; import android.graphics.drawable.GradientDrawable;
import android.net.Uri; import android.os.Bundle; import android.view.*; import android.widget.*;
/** OS decoder (MediaCodec via VideoView/MediaPlayer) fallback
 * for direct media files. No bundled codec, no patent issue:
 * Android platform decoder does the work locally. */
public class VideoActivity extends Activity {
  VideoView video; TextView status;
  protected void onCreate(Bundle b){ super.onCreate(b);
    String url=getIntent()!=null?getIntent().getStringExtra("url"):null;
    if(url==null&&getIntent()!=null&&getIntent().getData()!=null) url=getIntent().getData().toString();
    float den=getResources().getDisplayMetrics().density;
    LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.BLACK);
    LinearLayout bar=new LinearLayout(this); bar.setOrientation(LinearLayout.HORIZONTAL); bar.setGravity(Gravity.CENTER_VERTICAL);
    bar.setPadding((int)(12*den),(int)(10*den),(int)(12*den),(int)(8*den));
    TextView badge=new TextView(this); badge.setText("\u25cf OS decoder"); badge.setTextSize(11);
    badge.setTextColor(Color.rgb(251,146,60)); badge.setPadding((int)(10*den),(int)(5*den),(int)(10*den),(int)(5*den));
    GradientDrawable bg=new GradientDrawable(); bg.setShape(GradientDrawable.RECTANGLE); bg.setCornerRadius(20*den);
    bg.setColor(Color.argb(38,234,88,12)); badge.setBackground(bg);
    badge.setContentDescription("OS decoder playback. Tap to go back."); badge.setOnClickListener(v->finish());
    status=new TextView(this); status.setText(url==null?"":url); status.setTextColor(Color.WHITE); status.setTextSize(13);
    status.setSingleLine(true); status.setPadding((int)(12*den),0,0,0);
    bar.addView(badge); bar.addView(status,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1));
    video=new VideoView(this);
    MediaController mc=new MediaController(this); mc.setAnchorView(video); video.setMediaController(mc);
    video.setOnPreparedListener(mp->{ status.setText("Playing \u00b7 OS decoder"); video.start(); });
    video.setOnErrorListener((mp,w,e)->{ status.setText("Playback error "+w+"/"+e); return true; });
    if(url!=null) video.setVideoURI(Uri.parse(url));
    root.addView(bar); root.addView(video,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,0,1));
    setContentView(root);
  }
  protected void onPause(){ super.onPause(); if(video!=null&&video.isPlaying()) video.pause(); }
}
