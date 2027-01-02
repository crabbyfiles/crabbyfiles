package org.servo.servoview;
import android.app.Activity; import android.util.Size; import android.view.Surface;
/** Compile stub for own-engine-only builds (no Servo AAR).
 *  Real builds dex the official Servo AAR instead; see
 *  build-debug-apk.sh SERVO_AAR. Fallback is unavailable here. */
public class JNIServo {
  public interface Callbacks { void wakeup(); void onAlert(String m); void onLoadStarted();
    void onLoadEnded(); void onTitleChanged(String t); void onUrlChanged(String u);
    void onHistoryChanged(boolean a,boolean b); void onImeShow(); void onImeHide(); }
  public void init(Activity a,Object o,String u,Object p,boolean b,Callbacks c){
    if(c!=null) c.onAlert("Servo fallback not included in this build (own engine only)"); }
  public void loadUri(String u){} public void reload(){} public void stop(){} public void goForward(){} public void keydown(int k,int u){} public void keyup(int k,int u){} public void performUpdates(){} public void doFrame(){}
  public void addPlatformWindow(Size s,float d,Surface sf){} public void resumePainting(Surface sf,Size s){}
  public void resize(Size s){} public void pausePainting(){} public void goBack(){}
  public void touchDown(float x,float y,int id){} public void touchMove(float x,float y,int id){}
  public void touchUp(float x,float y,int id){} public void touchCancel(float x,float y,int id){}
}
