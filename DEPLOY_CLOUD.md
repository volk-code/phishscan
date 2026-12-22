# Put PhishScan in the cloud (Render)

After this, the dashboard has a public web address such as `https://phishscan-xxxx.onrender.com` that works from any phone or computer, without installing anything.

## 1. What "cloud computing" means for this project
Cloud computing means running your program on computers that a provider owns and keeps online, instead of on your own laptop.
We use the **PaaS** model (*Platform as a Service*): we hand over the code, and the platform (Render) builds it, runs it in a container, gives it a public **HTTPS** address and watches that it stays alive.

| Model | You manage | Example |
|---|---|---|
| IaaS (Infrastructure) | The server, the system, the program | Amazon EC2, Google Compute Engine |
| **PaaS (Platform)** | **Only the program (our case)** | **Render**, Heroku, Google App Engine |
| SaaS (Software) | Nothing, you just use it | Gmail, Google Docs |

```
 your files  --upload-->  GitHub (stores the code)
                              |   every change is deployed automatically (CI/CD)
                              v
 any browser --HTTPS-->  Render web service  =  container with FastAPI + the model + SQLite
```

Why it is useful: a public link instead of "it works on my computer", the same environment for everyone,
automatic rebuild on every change, free HTTPS, a health check (`/api/health`) that restarts the app if it stops answering,
and more power just by changing the plan.

## 2. Steps (about 20 minutes)
1. **Create a free GitHub account** (github.com). Use your own account.
2. **New repository**: name it `phishscan`, choose **Public**, click *Create repository*.
3. **Upload the files**: unzip the project on your computer. In the new repository click **Add file > Upload files** and drag **everything that is inside the unzipped project folder**
   (`app.py`, `render.yaml`, `static`, `models`, `data` ...). `app.py` and `render.yaml` must be at the top level of the repository, not inside another folder.
   The `data` folder is needed: the cloud build trains the dashboard's model from `data/real_links_train.csv.gz`.
   Click **Commit changes**.
4. **Create a free Render account** at render.com and choose *Sign up with GitHub*. The free instance needs no credit card.
5. In Render click **New > Blueprint**, choose the `phishscan` repository and click **Apply**.
   Render reads `render.yaml` and does the rest: installs the packages, trains the two models on its server (`build_model.py`, about 2 to 3 minutes) and starts the web server.
6. Wait 5 to 10 minutes for the first build. When the status says **Live**, open the address shown at the top of the service page.

**If the Blueprint option gives trouble**, create the service by hand: **New > Web Service**, pick the repository, then fill in:
* Runtime: `Python 3`
* Build command: `pip install -r requirements.txt && python build_model.py`
* Start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
* Instance type: `Free`
* Health check path (under Advanced): `/api/health`

## 3. Things to know (honest limits of the free plan)
* **It goes to sleep.** A free service stops after 15 minutes without visits. The first visit after that takes up to about a minute to wake it up.
  **Open the link 2 minutes before your presentation**, then it is fast.
* **The history is not permanent.** The disk of a free service is erased when it restarts or is redeployed, so the checked-links history (SQLite) starts again from the sample data.
  For a permanent history a database service would be needed. That is a natural next step.
* **Free hours.** The free plan gives 750 hours per month, which is enough for one service.
* The deployment was tested locally in a clean environment (fresh install, model built by `build_model.py`, started with `--host 0.0.0.0` and the `PORT` variable like Render does). It could not be tested on Render's own servers from where it was prepared, so if a build message looks strange, read the **Logs** tab of the service and, for a Python version message, see Render's page "Specifying a Python Version".

## 4. Why `build_model.py`?
A saved model file (`.joblib`) only loads safely with the same scikit-learn version that created it. The server may have a newer version.
So the cloud build trains both models again on the server with its own version: the part 1 model (`train.ipynb`) and the real-links model the dashboard uses (`real_model.py`, the same as step 8 of `train_real_links.ipynb`). `predictor.py` also has a safety net: if the dashboard's model file cannot be loaded, it is rebuilt automatically with `real_model.py`.

## 5. What to say to your teacher
"The dashboard and the model are deployed on a cloud platform (PaaS). The code is on GitHub, every change is built and deployed automatically, the app runs in a container behind HTTPS, and a health check keeps it monitored. The free plan sleeps when idle and has a temporary disk, so the next step would be a managed database and a paid always-on instance."
