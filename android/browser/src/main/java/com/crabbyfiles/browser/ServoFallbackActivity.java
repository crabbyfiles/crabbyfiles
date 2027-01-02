package com.crabbyfiles.browser;
import android.app.Activity; import android.graphics.Color; import android.os.Bundle; import android.util.Size;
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
    LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.rgb(18,18,22));
    TextView title=new TextView(this); title.setText("Crabby Browser \u00b7 Servo fallback (own engine is default)");
    title.setTextColor(Color.WHITE); title.setTextSize(13); title.setPadding(24,14,24,4);
    LinearLayout bar=new LinearLayout(this); bar.setOrientation(LinearLayout.HORIZONTAL);
    Button own=new Button(this); own.setText("Own engine"); own.setOnClickListener(v->finish());
    url=new EditText(this); url.setText(initial); url.setSingleLine(true); url.setTextColor(Color.WHITE); url.setHintTextColor(Color.GRAY);
    Button go=new Button(this); go.setText("Go");
    go.setOnClickListener(v->{ String u=url.getText().toString().trim(); if(!u.startsWith("http")) u="https://"+u; String fu=u; onGl(()->servo.loadUri(fu)); });
    bar.addView(own); bar.addView(url,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1)); bar.addView(go);
    surface=new SurfaceView(this); surface.getHolder().addCallback(this);
    surface.setOnTouchListener((v,e)->{ if(servo==null) return false; int id=e.getPointerId(e.getActionIndex());
      float x=e.getX(e.getActionIndex()),y=e.getY(e.getActionIndex());
      switch(e.getActionMasked()){case MotionEvent.ACTION_DOWN:case MotionEvent.ACTION_POINTER_DOWN:onGl(()->servo.touchDown(x,y,id));break;
      case MotionEvent.ACTION_MOVE:onGl(()->servo.touchMove(x,y,id));break;case MotionEvent.ACTION_UP:case MotionEvent.ACTION_POINTER_UP:onGl(()->servo.touchUp(x,y,id));break;
      case MotionEvent.ACTION_CANCEL:onGl(()->servo.touchCancel(x,y,id));break;} return true;});
    root.addView(title); root.addView(bar);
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
