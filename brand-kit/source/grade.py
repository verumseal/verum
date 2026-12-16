from PIL import Image
import numpy as np
Image.MAX_IMAGE_PIXELS=None
SX,SY=.565,.30   # where the seal rises, behind the rotunda
im=Image.open('../hi/fantasy.jpg').convert('RGB')
W,H=im.size; ch=int(W/3); top=int(H*0.10)
im=im.crop((0,top,W,top+ch)).resize((3000,1000),Image.LANCZOS)
a=np.asarray(im).astype(np.float32)/255
L=np.clip(((a[...,0]*.3+a[...,1]*.59+a[...,2]*.11)-.08)/.9,0,1)**1.35
stops=[(0,(8,6,5)),(.35,(46,30,16)),(.62,(132,88,38)),(.84,(224,168,62)),(1,(250,232,190))]
out=np.zeros_like(a)
for (p0,c0),(p1,c1) in zip(stops,stops[1:]):
    m=(L>=p0)&(L<=p1); t=((L-p0)/(p1-p0))[...,None]
    out=np.where(m[...,None],np.array(c0)/255*(1-t)+np.array(c1)/255*t,out)
out=out*.88+a*.12*np.array([1,.9,.75])
yy,xx=np.mgrid[0:1000,0:3000]/np.array([1000.,3000.])[:,None,None]
out=out*(1-.6*np.clip(1-yy*1.5,0,1)[...,None])
d=np.sqrt(((xx-SX)*3)**2+(yy-SY)**2)
glow=np.exp(-(d/0.62)**2)[...,None]; core=np.exp(-(d/0.22)**2)[...,None]
out=out*(.42+.58*glow)+glow*np.array([.32,.2,.05])*.5+core*np.array([.5,.34,.1])*.35
vig=np.clip(1-((xx-.5)**2*1.0+(yy-.45)**2*1.5),0,1)[...,None]
out=out*(.4+.6*vig)
Image.fromarray((np.clip(out,0,1)*255).astype(np.uint8)).save('bg.jpg',quality=94)
