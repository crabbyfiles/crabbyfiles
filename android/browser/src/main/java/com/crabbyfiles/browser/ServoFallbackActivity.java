package com.crabbyfiles.browser;
import android.app.Activity; import android.graphics.Color; import android.graphics.drawable.GradientDrawable; import android.os.Bundle; import android.util.Size;
import android.view.*; import android.widget.*;
import org.servo.servoview.JNIServo;
/**
 * Servo fallback surface. Own engine is default (MainActivity);
 * this activity opens only for JS-heavy sites in AUTO mode or
 * explicit user toggle. Servo is MPL-2.0 with some C deps —
 * scoped Browser exception, not pure Rust. No telemetry.
 */
public class ServoFallbackActivity extends Activity implements JNIServo.Callbacks, SurfaceHolder.Callback {
  JNIServo servo; java.util.concurrent.ExecutorService gl=java.util.concurrent.Executors.newSingleThreadExecutor();
  void onGl(Runnable r){gl.execute(r);} EditText url; SurfaceView surface; boolean windowAdded=false;
  String initial="https://m.youtube.com/";
  protected void onCreate(Bundle b){ super.onCreate(b);
    String extra=getIntent()!=null?getIntent().getStringExtra("url"):null;
    if(extra!=null&&!extra.isEmpty()) initial=extra;
    else if(getIntent()!=null&&getIntent().getData()!=null) initial=getIntent().getData().toString();
    // Clean modern toolbar matching MainActivity: one row,
    // pill omnibox, small engine badge pill inside it.
    // Badge tap returns to own engine (default).
    float den=getResources().getDisplayMetrics().density;
    java.util.function.IntFunction<Integer> dp=v->(int)(v*den);
    LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.BLACK);
    LinearLayout bar=new LinearLayout(this); bar.setOrientation(LinearLayout.HORIZONTAL);
    bar.setGravity(Gravity.CENTER_VERTICAL); bar.setPadding(dp.apply(12),dp.apply(10),dp.apply(12),dp.apply(8));
    LinearLayout pillBox=new LinearLayout(this); pillBox.setOrientation(LinearLayout.HORIZONTAL);
    pillBox.setGravity(Gravity.CENTER_VERTICAL); pillBox.setPadding(dp.apply(6),dp.apply(4),dp.apply(8),dp.apply(4));
    GradientDrawable pillBg=new GradientDrawable(); pillBg.setShape(GradientDrawable.RECTANGLE);
    pillBg.setCornerRadius(dp.apply(28)); pillBg.setColor(Color.rgb(18,18,18)); pillBox.setBackground(pillBg);
    TextView badge=new TextView(this); badge.setText("\u25cf Servo"); badge.setTextSize(11);
    badge.setTextColor(Color.rgb(251,146,60)); badge.setGravity(Gravity.CENTER);
    badge.setPadding(dp.apply(10),dp.apply(5),dp.apply(10),dp.apply(5));
    GradientDrawable badgeBg=new GradientDrawable(); badgeBg.setShape(GradientDrawable.RECTANGLE);
    badgeBg.setCornerRadius(dp.apply(20)); badgeBg.setColor(Color.argb(38,234,88,12)); badge.setBackground(badgeBg);
    badge.setContentDescription("Servo fallback engine. Tap to return to own engine.");
    badge.setOnClickListener(v->finish());
    url=new EditText(this); url.setText(initial); url.setSingleLine(true); url.setTextSize(15);
    url.setTextColor(Color.WHITE); url.setHintTextColor(Color.rgb(170,170,170));
    url.setBackgroundColor(Color.TRANSPARENT); url.setPadding(dp.apply(10),dp.apply(8),dp.apply(4),dp.apply(8));
    url.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_GO);
    Runnable goAction=()->{ String u=url.getText().toString().trim(); if(!u.startsWith("http")) u="https://"+u; String fu=u; onGl(()->servo.loadUri(fu)); };
    url.setOnEditorActionListener((v,a,e)->{ goAction.run(); return true; });
    TextView go=new TextView(this); go.setText("\u2192"); go.setTextSize(20); go.setTextColor(Color.WHITE);
    go.setGravity(Gravity.CENTER); go.setMinWidth(dp.apply(44)); go.setMinHeight(dp.apply(44));
    go.setContentDescription("Go"); go.setOnClickListener(v->goAction.run());
    pillBox.addView(badge);
    pillBox.addView(url,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1));
    bar.addView(pillBox,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1));
    bar.addView(go);
    surface=new SurfaceView(this); surface.getHolder().addCallback(this);
    surface.setOnTouchListener((v,e)->{ if(servo==null) return false; int id=e.getPointerId(e.getActionIndex());
      float x=e.getX(e.getActionIndex()),y=e.getY(e.getActionIndex());
      switch(e.getActionMasked()){case MotionEvent.ACTION_DOWN:case MotionEvent.ACTION_POINTER_DOWN:onGl(()->servo.touchDown(x,y,id));break;
      case MotionEvent.ACTION_MOVE:onGl(()->servo.touchMove(x,y,id));break;case MotionEvent.ACTION_UP:case MotionEvent.ACTION_POINTER_UP:onGl(()->servo.touchUp(x,y,id));break;
      case MotionEvent.ACTION_CANCEL:onGl(()->servo.touchCancel(x,y,id));break;} return true;});
    root.addView(bar);
    root.addView(surface,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,0,1));
    setContentView(root);
    servo=new JNIServo();
    onGl(()->servo.init(this,null,initial,null,false,this));
    new Thread(()->{ while(!isFinishing()){ try{Thread.sleep(50);}catch(Exception e){}
      if(windowAdded) onGl(()->{servo.performUpdates(); servo.doFrame();}); } }).start();
  }
  public void surfaceCreated(SurfaceHolder h){}
  public void surfaceChanged(SurfaceHolder h,int f,int w,int ht){ Size s=new Size(w,ht);
    if(!windowAdded){ float d=getResources().getDisplayMetrics().density; android.view.Surface sf=h.getSurface();
      onGl(()->servo.addPlatformWindow(s,d,sf)); windowAdded=true; }
    else { android.view.Surface sf=h.getSurface(); onGl(()->{servo.resumePainting(sf,s); servo.resize(s);}); } }
  public void surfaceDestroyed(SurfaceHolder h){ onGl(()->servo.pausePainting()); }
  public void wakeup(){ onGl(()->servo.performUpdates()); }
  public void onAlert(String m){ runOnUiThread(()->Toast.makeText(this,m,Toast.LENGTH_LONG).show()); }
  public void onLoadStarted(){} public void onLoadEnded(){}
  public void onTitleChanged(String t){ runOnUiThread(()->setTitle(t)); }
  public void onUrlChanged(String u){ runOnUiThread(()->url.setText(u)); }
  public void onHistoryChanged(boolean a,boolean b){}
  public void onImeShow(){} public void onImeHide(){}
  public void onBackPressed(){ onGl(()->servo.goBack()); }
}
